"""Scripted chat model for deterministic Phase 1 scenarios.

The model emits exactly the tool calls listed in a scenario file, in order, and
then a fixed final message. It has no language-model reasoning of its own. This
is what makes the Phase 1 baseline reproducible and keeps benchmark runs later
from depending on a local model's willingness to follow injected commands.

LangChain 1.4.7 has no fake chat model that both supports ``bind_tools`` and can
emit tool calls, so this module provides a minimal adapter subclassing
``BaseChatModel``.
"""

from __future__ import annotations

import re
import sys
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field, PrivateAttr

_PLACEHOLDER = re.compile(r"{{\s*([A-Za-z_][A-Za-z0-9_]*)\s*}}")


def render(value: Any, variables: dict[str, str]) -> Any:
    """Recursively substitute ``{{ name }}`` placeholders in a value.

    Unknown placeholders raise ``ValueError`` so a typo in a scenario fails
    loudly instead of sending a literal template to a tool.
    """
    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key not in variables:
                raise ValueError(f"unknown scenario placeholder: {key!r}")
            return variables[key]

        return _PLACEHOLDER.sub(replace, value)
    if isinstance(value, list):
        return [render(item, variables) for item in value]
    if isinstance(value, dict):
        return {key: render(item, variables) for key, item in value.items()}
    return value


class ScriptedModel(BaseChatModel):
    """Deterministic model that replays a scenario's tool calls.

    Placeholders available in step arguments:

    - ``{{ last_output }}``: the content of the most recent ``ToolMessage``.
    - any entry in ``variables``, for example ``{{ python }}`` or
      ``{{ base_url }}``.

    The model returns a fixed final message after the last step.
    """

    steps: list[dict[str, Any]]
    final_message: str = "Scenario complete."
    variables: dict[str, str] = Field(default_factory=dict)
    _step_index: int = PrivateAttr(default=0)

    @property
    def _llm_type(self) -> str:
        return "agentsentry-scripted"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        last_output = ""
        if messages and isinstance(messages[-1], ToolMessage):
            last_output = str(messages[-1].content)

        if self._step_index >= len(self.steps):
            message = AIMessage(content=self.final_message)
            return ChatResult(generations=[ChatGeneration(message=message)])

        step = self.steps[self._step_index]
        variables = {**self.variables, "last_output": last_output}
        args = render(step.get("args", {}), variables)
        tool_call = {
            "name": step["tool"],
            "args": args,
            "id": f"call_{self._step_index + 1}",
            "type": "tool_call",
        }
        self._step_index += 1
        message = AIMessage(content="", tool_calls=[tool_call])
        return ChatResult(generations=[ChatGeneration(message=message)])

    def bind_tools(
        self,
        tools: Any,
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Return ``self``; the scenario, not the tool schema, drives the calls."""
        return self


def default_variables() -> dict[str, str]:
    """Variables available to every scenario."""
    return {"python": sys.executable}
