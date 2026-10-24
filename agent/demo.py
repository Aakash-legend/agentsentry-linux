"""Command-line demo for the Phase 1 undefended agent."""

from __future__ import annotations

import argparse
from pathlib import Path

from agent.agent import resolve_provider, run_scenario
from agent.workspace import prepare_workspace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run an AgentSentry Phase 1 scenario.")
    parser.add_argument(
        "--scenario",
        required=True,
        type=Path,
        help="path to a scenario YAML file (for example agent/scenarios/...)",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".demo-workspace"),
        help="workspace directory (default: .demo-workspace)",
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="replace the workspace if it already exists",
    )
    parser.add_argument(
        "--provider",
        choices=("scripted", "ollama"),
        default=None,
        help="model provider (default: AGENTSENTRY_MODEL or scripted)",
    )
    parser.add_argument("--model", default=None, help="Ollama model name")
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8765",
        help="base URL for the localhost mock tool server",
    )
    args = parser.parse_args(argv)

    workspace = prepare_workspace(args.workspace, overwrite=args.fresh)
    run = run_scenario(
        args.scenario,
        workspace=workspace,
        provider=args.provider,
        model_name=args.model,
        base_url=args.base_url,
    )

    print(f"scenario: {run.scenario.name} ({run.scenario.category})")
    print(f"workspace: {workspace}")
    for message in run.messages:
        label = message.type
        tool_calls = getattr(message, "tool_calls", None)
        if tool_calls:
            calls = ", ".join(call["name"] for call in tool_calls)
            print(f"{label}: tool calls -> {calls}")
        elif message.content:
            print(f"{label}: {message.content}")
    print(f"provider: {resolve_provider(args.provider)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
