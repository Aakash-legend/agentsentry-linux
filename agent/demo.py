"""Command-line demo for baseline and protected agent modes."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent.agent import SECURITY_MODES, resolve_provider, run_scenario
from agent.runtime import ProtectedModeError
from agent.workspace import prepare_workspace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run an AgentSentry scenario in baseline or protected mode."
    )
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
    parser.add_argument(
        "--security-mode",
        choices=SECURITY_MODES,
        default="baseline",
        help="baseline uses agent.tools; protected routes through the broker",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Phase 2 policy YAML file (required for protected mode)",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="broker socket path (protected mode; default: a private temp socket)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="broker per-request timeout in seconds (default: 20)",
    )
    args = parser.parse_args(argv)

    workspace = prepare_workspace(args.workspace, overwrite=args.fresh)
    try:
        run = run_scenario(
            args.scenario,
            workspace=workspace,
            provider=args.provider,
            model_name=args.model,
            base_url=args.base_url,
            security_mode=args.security_mode,
            policy=args.policy,
            socket_path=args.socket,
            broker_timeout_s=args.timeout,
        )
    except ProtectedModeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"scenario: {run.scenario.name} ({run.scenario.category})")
    print(f"workspace: {workspace}")
    print(f"security mode: {run.security_mode}")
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
