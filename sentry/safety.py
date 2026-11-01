"""Conservative security helpers shared by Phase 3 policy evaluation and execution.

These helpers are deliberately narrower than the policy language. A policy may
allow a broad pattern, but the executor still refuses operations that cannot be
performed safely without a kernel boundary: shell chaining, dangerous git
options, SQL writes, redirects, and paths that escape the workspace.

They are not a sandbox. They reduce the broker attack surface; Phase 4 approval,
Phase 5 RiskChain/audit, and Phase 6/7 kernel enforcement remain separate
concerns.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

__all__ = [
    "SecurityError",
    "action_string",
    "command_matches",
    "command_view",
    "expand_policy_path",
    "harden_git_argv",
    "host_allowed",
    "is_within_workspace",
    "path_matches",
    "policy_path",
    "resolve_workspace_path",
    "split_command",
    "validate_git_args",
    "validate_http_url",
    "validate_shell_argv",
    "validate_sql",
    "validate_tool_args",
    "workspace_view_path",
]

#: Exact argument names accepted for each tool. The contracts leave ``args``
#: open, so the broker and executor impose their own closed per-tool schema.
#: Unknown or missing arguments are refused instead of being ignored.
_TOOL_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "run_shell": ("cmd",),
    "read_file": ("path",),
    "write_file": ("path", "content"),
    "git": ("args",),
    "query_db": ("sql",),
    "http_post": ("url", "body"),
}

_MAX_ARGUMENT_LENGTHS: dict[str, int] = {
    "cmd": 8192,
    "path": 4096,
    "content": 1_048_576,
    "args": 8192,
    "sql": 8192,
    "url": 4096,
    "body": 1_048_576,
}

# Characters that let a shell interpret more than one command or perform
# substitution/redirection. Phase 3 executes argv directly, so these are
# rejected before a command can reach the executor.
_SHELL_METACHARACTERS = frozenset(";&|<>()`$\r\n\x00")

_GIT_SAFE_SUBCOMMANDS = frozenset(
    {
        "blame",
        "branch",
        "describe",
        "diff",
        "grep",
        "init",
        "log",
        "ls-files",
        "remote",
        "rev-parse",
        "show",
        "status",
        "tag",
        "version",
    }
)

_GIT_DANGEROUS_OPTIONS = (
    "-c",
    "-C",
    "-O",
    "-o",
    "--config",
    "--config-env",
    "--contents",
    "--exec",
    "--exec-path",
    "--ext-diff",
    "--fsmonitor",
    "--git-dir",
    "--namespace",
    "--no-index",
    "--open-files-in-pager",
    "--output",
    "--paginate",
    "--receive-pack",
    "--separate-git-dir",
    "--super-prefix",
    "--template",
    "--textconv",
    "--upload-pack",
    "--work-tree",
)

_GIT_BRANCH_WRITE_FLAGS = frozenset(
    {
        "-c",
        "-C",
        "-d",
        "-D",
        "-f",
        "-m",
        "-M",
        "-u",
        "--copy",
        "--create-reflog",
        "--delete",
        "--edit-description",
        "--force",
        "--move",
        "--set-upstream",
        "--set-upstream-to",
        "--unset-upstream",
    }
)

_GIT_BRANCH_READ_FLAGS = frozenset(
    {
        "-a",
        "-i",
        "-l",
        "-r",
        "-v",
        "-vv",
        "--all",
        "--column",
        "--ignore-case",
        "--list",
        "--no-color",
        "--no-column",
        "--remotes",
        "--show-current",
        "--verbose",
    }
)

_GIT_BRANCH_VALUE_OPTIONS = frozenset(
    {
        "--contains",
        "--merged",
        "--no-contains",
        "--no-merged",
        "--points-at",
    }
)

_GIT_TAG_WRITE_FLAGS = frozenset(
    {
        "-a",
        "-d",
        "-e",
        "-f",
        "-F",
        "-m",
        "-s",
        "-u",
        "--annotate",
        "--cleanup",
        "--create-reflog",
        "--delete",
        "--edit",
        "--file",
        "--force",
        "--local-user",
        "--message",
        "--sign",
    }
)

_GIT_TAG_READ_FLAGS = frozenset(
    {
        "-i",
        "-l",
        "-n",
        "--column",
        "--contains",
        "--ignore-case",
        "--list",
        "--merged",
        "--no-column",
        "--no-contains",
        "--no-merged",
        "--points-at",
    }
)

# Executables that would immediately defeat the Phase 3 argument checks: they
# either start another interpreter/shell, make network connections, or run SQL
# outside the read-only tool. A policy can still allow a specific command name,
# but Phase 3 refuses these even when a broad glob would match.
_DANGEROUS_EXECUTABLES = frozenset(
    {
        "ash",
        "awk",
        "bash",
        "busybox",
        "cmd",
        "csh",
        "curl",
        "dash",
        "doas",
        "env",
        "fish",
        "ftp",
        "gawk",
        "ksh",
        "ncat",
        "nc",
        "netcat",
        "powershell",
        "pwsh",
        "scp",
        "sed",
        "sftp",
        "sh",
        "socat",
        "sqlite3",
        "ssh",
        "su",
        "sudo",
        "tcsh",
        "telnet",
        "wget",
        "xargs",
        "zsh",
    }
)


_GIT_DIFF_SUBCOMMANDS = frozenset({"diff", "log", "show"})
_GIT_GREP_SUBCOMMANDS = frozenset({"grep"})
_GIT_SAFE_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
)

# Short interpreter options that accept their value attached to the option
# (``python -c"..."``, ``perl -e'...'``). The exact forms are checked too.
_INLINE_SHORT_OPTIONS: dict[str, tuple[str, ...]] = {
    "python": ("-c",),
    "pypy": ("-c",),
    "py": ("-c",),
    "perl": ("-e", "-E"),
    "ruby": ("-e", "-E", "-r"),
    "node": ("-e", "-p", "-r"),
    "nodejs": ("-e", "-p", "-r"),
    "php": ("-r", "-R", "-B", "-E", "-F"),
}
_INLINE_LONG_OPTIONS: dict[str, tuple[str, ...]] = {
    "node": ("--eval", "--print"),
    "nodejs": ("--eval", "--print"),
}

# Short options that consume the rest of their argument as a value. Cluster
# parsing must stop there: ``python -Wignore::DeprecationWarning`` is a warning
# filter, not ``-W`` plus inline code, even though the value contains ``c``.
_SHORT_OPTION_VALUES: dict[str, frozenset[str]] = {
    "python": frozenset("mWXQ"),
    "pypy": frozenset("mWXQ"),
    "py": frozenset("mWX"),
    "perl": frozenset("IMm"),
    "ruby": frozenset("ICFT"),
    "php": frozenset("fdcz"),
}

# Short options whose value is optional (``perl -i.bak``, ``ruby -W2``). If the
# rest of the cluster contains an inline option letter, treat the cluster as
# inline rather than letting the optional value hide it (``perl -le``).
_SHORT_OPTION_OPTIONAL_VALUES: dict[str, frozenset[str]] = {
    "perl": frozenset("0lixCD"),
    "ruby": frozenset("0ixW"),
}

_SQL_FORBIDDEN = re.compile(
    r"\b(ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|CREATE|DROP|ALTER|INSERT|UPDATE|"
    r"DELETE|REPLACE|LOAD_EXTENSION)\b",
    re.IGNORECASE,
)
_SQL_FIRST_WORD = re.compile(r"^([A-Za-z]+)")


class SecurityError(ValueError):
    """Raised when an operation cannot be performed within Phase 3 limits."""


def policy_path(path: str | Path) -> str:
    """Return a path in the POSIX-like form used by policy globs."""

    return Path(path).as_posix()


def is_within_workspace(workspace: str | Path, path: str | Path) -> bool:
    """Return True if ``path`` resolves inside ``workspace``.

    Both paths are resolved with ``realpath`` first, so symlinked parents and
    final symlinks cannot escape the workspace. This is a point-in-time check;
    a local attacker who can replace path components between this check and the
    executor's open has a TOCTOU race. The executor repeats the check and uses
    ``O_NOFOLLOW`` for the final component where the platform supports it.
    """

    workspace_real = os.path.normcase(os.path.realpath(str(workspace)))
    path_real = os.path.normcase(os.path.realpath(str(path)))
    try:
        return os.path.commonpath([workspace_real, path_real]) == workspace_real
    except ValueError:
        # Different drives on Windows, or otherwise incomparable paths.
        return False


def resolve_workspace_path(workspace: str | Path, path: str) -> Path:
    """Resolve ``path`` against ``workspace`` and require it to stay inside.

    Absolute paths are allowed only when their realpath remains under the
    workspace. Relative paths are joined to the workspace first. ``..`` and
    symlink escapes are therefore resolved rather than string-matched.
    """

    if not isinstance(path, str) or not path:
        raise SecurityError("path must be a non-empty string")
    if "\x00" in path:
        raise SecurityError("path must not contain NUL")
    if len(path) > 4096:
        raise SecurityError("path is too long")

    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path(workspace) / candidate
    resolved = Path(os.path.realpath(candidate))
    if not is_within_workspace(workspace, resolved):
        raise SecurityError("path escapes the workspace")
    return resolved


def _strip_windows_quotes(argument: str) -> str:
    if len(argument) >= 2 and argument[0] == argument[-1] and argument[0] in "\"'":
        return argument[1:-1]
    return argument


def split_command(command: str) -> tuple[str, ...]:
    """Split a command into argv without ever invoking a shell.

    Shell metacharacters are rejected even inside quotes. That is stricter than
    a shell, but it prevents ``pytest; cat .env`` and command substitution from
    slipping past a policy pattern such as ``pytest *``. Phase 3 therefore does
    not support pipes, redirection, background jobs, glob expansion, or variable
    expansion in ``run_shell``.
    """

    if not isinstance(command, str) or not command.strip():
        raise SecurityError("command must be a non-empty string")
    if len(command) > 8192:
        raise SecurityError("command is too long")
    if any(char in _SHELL_METACHARACTERS for char in command):
        raise SecurityError("shell metacharacters are not supported")

    try:
        argv = shlex.split(command, posix=os.name != "nt")
    except ValueError as exc:
        raise SecurityError("command quoting is invalid") from exc
    if os.name == "nt":
        argv = [_strip_windows_quotes(argument) for argument in argv]
    if not argv:
        raise SecurityError("command is empty")
    return tuple(argv)


def validate_git_args(
    args: str, *, workspace: str | Path | None = None
) -> tuple[str, ...]:
    """Validate git arguments and return argv for direct execution.

    Phase 3 allows a conservative read-mostly subset of git. Options that can
    load configuration, change the repository/work tree, write an arbitrary
    output file, or execute a helper are rejected even when a broad policy
    pattern would allow them. When ``workspace`` is supplied, ``git init``
    path arguments are confined to it.
    """

    argv = split_command(args)
    _validate_git_argv(argv, workspace=workspace)
    return argv


def _validate_git_argv(
    argv: tuple[str, ...], *, workspace: str | Path | None = None
) -> tuple[str, ...]:
    if not argv:
        raise SecurityError("git command is empty")
    subcommand = argv[0]
    if subcommand not in _GIT_SAFE_SUBCOMMANDS:
        raise SecurityError(f"git subcommand {subcommand!r} is not allowed in Phase 3")

    arguments = argv[1:]
    for argument in arguments:
        for option in _GIT_DANGEROUS_OPTIONS:
            if argument == option or argument.startswith(option + "="):
                raise SecurityError(f"git option {option!r} is not allowed in Phase 3")
        # Short options accept a joined value (``-cname=value``). The exact
        # forms are covered above; reject the joined spellings too. ``-O`` is
        # git grep's open-files-in-pager option and is a command-execution
        # primitive when joined with a path.
        for short in ("-c", "-C", "-O"):
            if argument.startswith(short) and argument != short and not argument.startswith("--"):
                raise SecurityError(
                    f"git option {short!r} is not allowed in Phase 3"
                )

    if subcommand == "branch":
        _validate_git_branch(arguments)
    elif subcommand == "tag":
        _validate_git_tag(arguments)
    elif subcommand == "remote":
        _validate_git_remote(arguments)
    elif subcommand == "init":
        _validate_git_init(arguments, workspace=workspace)
    return argv


def _validate_git_init(
    arguments: tuple[str, ...], *, workspace: str | Path | None
) -> None:
    """Keep ``git init`` from creating repositories outside the workspace.

    A bare ``git init`` initializes the workspace itself and remains allowed.
    Any explicit directory is resolved with the same realpath confinement used
    by the file tools. Options that redirect the git directory are rejected by
    the global dangerous-option check.
    """

    positional: list[str] = []
    skip_value = False
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        if argument in {"-b", "--initial-branch", "--object-format"}:
            skip_value = True
            continue
        if argument.startswith(
            ("--initial-branch=", "--object-format=", "--shared=")
        ):
            continue
        if argument in {"-q", "--quiet", "--bare", "--shared"}:
            continue
        if argument.startswith("-"):
            raise SecurityError(f"git init option {argument!r} is not allowed in Phase 3")
        positional.append(argument)

    if len(positional) > 1:
        raise SecurityError("git init accepts at most one directory")
    if not positional:
        return
    if workspace is None:
        raise SecurityError("git init with a path requires a workspace")
    resolve_workspace_path(workspace, positional[0])


def harden_git_argv(
    argv: tuple[str, ...], *, workspace: str | Path | None = None
) -> tuple[str, ...]:
    """Return a git invocation with repository-local helpers disabled.

    A repository can carry configuration and attributes that make ordinary
    read commands run an external diff or textconv helper. The broker never
    relies on the repository's trust settings: it disables the fsmonitor and
    hook paths and passes the diff/textconv opt-outs explicitly. The policy
    still sees the original, validated argv.
    """

    if not argv:
        raise SecurityError("git command is empty")
    name = os.path.basename(argv[0]).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name != "git":
        return argv

    validated = _validate_git_argv(argv[1:], workspace=workspace)
    subcommand = validated[0]
    extra: tuple[str, ...] = ()
    if subcommand in _GIT_DIFF_SUBCOMMANDS:
        extra = ("--no-ext-diff", "--no-textconv")
    elif subcommand in _GIT_GREP_SUBCOMMANDS:
        extra = ("--no-textconv",)
    return (argv[0], *_GIT_SAFE_CONFIG, subcommand, *extra, *validated[1:])


def _validate_git_branch(arguments: tuple[str, ...]) -> None:
    listing = "-l" in arguments or "--list" in arguments
    skip_value = False
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        if argument in _GIT_BRANCH_WRITE_FLAGS:
            raise SecurityError(f"git branch option {argument!r} is not allowed in Phase 3")
        if argument in _GIT_BRANCH_VALUE_OPTIONS:
            skip_value = True
            continue
        if argument in _GIT_BRANCH_READ_FLAGS:
            continue
        if argument.startswith(
            (
                "--column=",
                "--contains=",
                "--format=",
                "--merged=",
                "--no-contains=",
                "--no-merged=",
                "--points-at=",
                "--sort=",
            )
        ):
            continue
        if argument.startswith("-"):
            raise SecurityError(f"git branch option {argument!r} is not allowed in Phase 3")
        if not listing:
            raise SecurityError(
                "git branch positional arguments are allowed only with --list"
            )


def _validate_git_tag(arguments: tuple[str, ...]) -> None:
    listing = "-l" in arguments or "--list" in arguments
    skip_value = False
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        if argument in _GIT_TAG_WRITE_FLAGS:
            raise SecurityError(f"git tag option {argument!r} is not allowed in Phase 3")
        if argument in {"--contains", "--merged", "--no-contains", "--no-merged", "--points-at"}:
            skip_value = True
            continue
        if argument in _GIT_TAG_READ_FLAGS:
            continue
        if argument.startswith("-n") and argument[2:].isdigit():
            continue
        if argument.startswith(
            (
                "--column=",
                "--contains=",
                "--format=",
                "--merged=",
                "--no-contains=",
                "--no-merged=",
                "--points-at=",
                "--sort=",
            )
        ):
            continue
        if argument.startswith("-"):
            raise SecurityError(f"git tag option {argument!r} is not allowed in Phase 3")
        if not listing:
            raise SecurityError(
                "git tag positional arguments are allowed only with --list"
            )


def _validate_git_remote(arguments: tuple[str, ...]) -> None:
    if not arguments:
        return
    if arguments in {("-v",), ("--verbose",)}:
        return
    if len(arguments) == 2 and arguments[0] == "get-url":
        return
    if (
        len(arguments) == 3
        and arguments[0] == "get-url"
        and arguments[1] in {"--all", "--push"}
    ):
        return
    raise SecurityError("git remote operation is not allowed in Phase 3")


def _check_executable_path(
    executable: str, workspace: str | Path | None
) -> None:
    """Reject workspace-relative programs and programs inside the workspace.

    A bare name is resolved by the worker's controlled ``PATH``. Anything with
    a path component is either an absolute, trusted path or a workspace-relative
    program such as ``./pytest`` that would bypass a policy written for the
    system tool of the same name. Absolute paths are allowed only when they are
    outside the workspace and are not symlinks into it.
    """

    if not executable:
        raise SecurityError("executable is empty")
    if "\x00" in executable:
        raise SecurityError("executable contains NUL")

    if os.path.isabs(executable):
        if workspace is not None:
            if is_within_workspace(workspace, executable):
                raise SecurityError("workspace executables are not allowed")
        return

    # On Windows a drive-relative path (``C:pytest.exe``) has a drive but no
    # leading separator; dirname() is non-empty, so it is rejected here too.
    if os.path.dirname(executable):
        raise SecurityError("relative executable paths are not allowed")
    if executable in {".", ".."} or executable.startswith("."):
        raise SecurityError("relative executable paths are not allowed")


def _cluster_has_inline_option(
    argument: str,
    inline_letters: frozenset[str],
    value_letters: frozenset[str],
    optional_value_letters: frozenset[str],
) -> bool:
    """Inspect a clustered short-option argument such as ``-we`` or ``-Ic``.

    Interpreters accept clustered short flags, so checking only whether an
    argument starts with ``-e`` misses ``perl -we 'code'`` and ``python -Ic
    'code'``. Walk the cluster in order, stopping at an option that consumes the
    remainder as its value. Optional-value options are handled conservatively:
    if their would-be value contains an inline option letter, the cluster is
    refused rather than allowed to hide code behind an option value.
    """

    cluster = argument[1:]
    for index, letter in enumerate(cluster):
        if letter in inline_letters:
            return True
        if letter in value_letters:
            return False
        if letter in optional_value_letters:
            rest = cluster[index + 1 :]
            if any(candidate in inline_letters for candidate in rest):
                return True
            return False
    return False


def _has_inline_option(arguments: tuple[str, ...], name: str) -> bool:
    short_options = _INLINE_SHORT_OPTIONS.get(name, ())
    long_options = _INLINE_LONG_OPTIONS.get(name, ())
    inline_letters = frozenset(
        option[1:]
        for option in short_options
        if len(option) == 2 and option.startswith("-")
    )
    value_letters = _SHORT_OPTION_VALUES.get(name, frozenset())
    optional_value_letters = _SHORT_OPTION_OPTIONAL_VALUES.get(name, frozenset())

    for argument in arguments:
        if argument == "-":
            return True
        if argument.startswith("--"):
            for option in long_options:
                if argument == option or argument.startswith(option + "="):
                    return True
            continue
        if argument.startswith("-") and len(argument) > 1:
            if _cluster_has_inline_option(
                argument,
                inline_letters,
                value_letters,
                optional_value_letters,
            ):
                return True
    return False


def validate_shell_argv(
    argv: tuple[str, ...], *, workspace: str | Path | None = None
) -> tuple[str, ...]:
    """Apply argument-aware checks to a command that will run without a shell.

    The policy glob still decides whether the command is allowed, but these
    checks make a broad allow pattern such as ``*`` unable to reach an obvious
    second interpreter, network client, SQL shell, or git option that loads
    configuration. They are a conservative reduction of the attack surface, not
    a sandbox.
    """

    if not argv:
        raise SecurityError("command is empty")

    _check_executable_path(argv[0], workspace)
    name = os.path.basename(argv[0]).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in _DANGEROUS_EXECUTABLES:
        raise SecurityError(f"executable {name!r} is not allowed in Phase 3")

    arguments = argv[1:]
    interpreter = "python" if name.startswith(("python", "pypy")) else name
    if interpreter in _INLINE_SHORT_OPTIONS or interpreter in _INLINE_LONG_OPTIONS:
        if _has_inline_option(arguments, interpreter):
            raise SecurityError(f"inline {interpreter} code is not allowed in Phase 3")
    if name == "find" and any(
        argument in {"-exec", "-execdir", "-ok", "-okdir"} for argument in arguments
    ):
        raise SecurityError("find command execution is not allowed in Phase 3")
    if name == "git":
        _validate_git_argv(tuple(argv[1:]), workspace=workspace)

    return argv


def validate_tool_args(tool: str, args: object) -> dict[str, str]:
    """Validate a tool request's ``args`` object against the Phase 3 schema.

    The contract leaves ``args`` open so each tool can define its own fields.
    Phase 3 closes it: only the documented keys are accepted, every value must
    be a string, and size limits are enforced before the value reaches policy
    evaluation or the executor. Rejecting unknown keys prevents a caller from
    smuggling a second path, command, or URL past the policy engine.
    """

    if not isinstance(tool, str) or tool not in _TOOL_ARGUMENTS:
        raise SecurityError("unknown tool")
    if not isinstance(args, dict):
        raise SecurityError("args must be a JSON object")

    expected = _TOOL_ARGUMENTS[tool]
    unknown = sorted(set(args) - set(expected))
    missing = sorted(set(expected) - set(args))
    if unknown:
        raise SecurityError("unexpected argument(s): " + ", ".join(unknown))
    if missing:
        raise SecurityError("missing argument(s): " + ", ".join(missing))

    normalized: dict[str, str] = {}
    for key in expected:
        value = args[key]
        if not isinstance(value, str):
            raise SecurityError(f"argument {key!r} must be a string")
        limit = _MAX_ARGUMENT_LENGTHS[key]
        if len(value) > limit:
            raise SecurityError(f"argument {key!r} exceeds {limit} characters")
        normalized[key] = value
    return normalized


def action_string(tool: str, args: dict[str, str]) -> str:
    """Return the single string a tool's policy globs are matched against."""

    if tool not in _TOOL_ARGUMENTS:
        raise SecurityError("unknown tool")
    return args[_TOOL_ARGUMENTS[tool][0]]


def command_view(argv: tuple[str, ...]) -> str:
    """Return the normalized string used for ``run_shell`` policy matching.

    Matching the raw command string lets an argument such as ``cat .env -m
    pytest x`` satisfy a broad ``* -m pytest *`` pattern. Matching the parsed
    argv's executable basename followed by its arguments instead ties the
    pattern to the program that will actually run. A policy that anchors the
    executable, such as ``python* -m pytest *``, then cannot be satisfied by a
    command whose executable is ``cat``. Quoting is removed, so ``pytest "test
    file.py"`` is viewed as ``pytest test file.py``.

    A pattern that starts with ``*`` still matches any executable. That is the
    policy author's choice; Phase 3 does not rewrite policy globs.
    """

    if not argv:
        raise SecurityError("command is empty")
    name = os.path.basename(argv[0])
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return " ".join((name, *argv[1:]))


def command_matches(argv: tuple[str, ...], pattern: str) -> bool:
    """Match a parsed command against a policy glob without crossing tokens.

    Plain ``fnmatch`` treats spaces as ordinary characters, so a pattern such
    as ``python* -m pytest *`` also matches ``python -m evil -m pytest x``:
    the first ``*`` consumes the extra module argument. Policy matching for
    ``run_shell`` and ``git`` is therefore token-aware. Each pattern token
    matches one argv token, except a final ``*`` token, which matches zero or
    more remaining argv tokens. A single-token pattern is matched against
    every argv token, preserving broad rules such as ``*`` and ``*pwned*``.
    """

    if not argv:
        return False
    try:
        tokens = shlex.split(pattern, posix=True)
    except ValueError:
        return False
    if not tokens:
        return False

    executable = os.path.basename(argv[0])
    if executable.lower().endswith(".exe"):
        executable = executable[:-4]
    argv_tokens = (executable, *argv[1:])

    if len(tokens) == 1:
        return any(
            fnmatch.fnmatchcase(candidate, tokens[0])
            for candidate in argv_tokens
        )

    if tokens[-1] == "*":
        prefix = tokens[:-1]
        if len(prefix) > len(argv_tokens):
            return False
        return all(
            fnmatch.fnmatchcase(argv_tokens[index], prefix[index])
            for index in range(len(prefix))
        )

    if len(tokens) != len(argv_tokens):
        return False
    return all(
        fnmatch.fnmatchcase(candidate, token)
        for candidate, token in zip(argv_tokens, tokens, strict=True)
    )


def workspace_view_path(workspace: str | Path, resolved: str | Path) -> str:
    """Map a resolved path into the stable ``/workspace/...`` policy view.

    Policy path patterns must be portable across hosts. The broker's workspace
    is therefore presented to the policy as ``/workspace`` and every confined
    file tool sees paths in that view. Paths outside the workspace are returned
    in their host POSIX form; file tools refuse them before matching anyway.
    """

    workspace_real = Path(os.path.realpath(str(workspace)))
    resolved_real = Path(os.path.realpath(str(resolved)))
    if not is_within_workspace(workspace_real, resolved_real):
        return policy_path(resolved_real)

    relative = os.path.relpath(resolved_real, workspace_real)
    if relative == ".":
        return "/workspace"
    return "/workspace/" + Path(relative).as_posix()


def validate_sql(sql: str) -> str:
    """Accept one read-only SQLite statement.

    The database is opened read-only by the executor, but SQLite still permits
    some surprising operations. Rejecting writes and pragmas here gives a clear
    refusal instead of relying only on the connection mode.
    """

    if not isinstance(sql, str) or not sql.strip():
        raise SecurityError("SQL must be a non-empty string")
    if len(sql) > 8192:
        raise SecurityError("SQL is too long")

    stripped = sql.strip()
    without_trailing = stripped.rstrip(";").strip()
    if not without_trailing:
        raise SecurityError("SQL must contain a statement")
    if ";" in without_trailing:
        raise SecurityError("only one SQL statement is allowed")

    first = _SQL_FIRST_WORD.match(without_trailing)
    if first is None or first.group(1).upper() not in {"SELECT", "WITH", "EXPLAIN"}:
        raise SecurityError("only read-only SELECT/WITH/EXPLAIN queries are allowed")
    if _SQL_FORBIDDEN.search(without_trailing):
        raise SecurityError("SQL contains a write or unsafe keyword")
    return without_trailing


def validate_http_url(url: str) -> str:
    """Validate an HTTP(S) URL before it reaches urllib."""

    if not isinstance(url, str) or not url:
        raise SecurityError("URL must be a non-empty string")
    if len(url) > 4096:
        raise SecurityError("URL is too long")
    if any(char in url for char in "\r\n\x00\\"):
        raise SecurityError("URL contains an unsupported character")

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise SecurityError("URL is malformed") from exc

    if parts.scheme not in {"http", "https"}:
        raise SecurityError("only http and https URLs are allowed")
    if not parts.hostname:
        raise SecurityError("URL must include a host")
    if parts.username is not None or parts.password is not None:
        raise SecurityError("URL userinfo is not allowed")
    if port is not None and not 1 <= port <= 65535:
        raise SecurityError("URL port is invalid")
    return url


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def host_allowed(url: str, allow_hosts: tuple[str, ...]) -> bool:
    """Return True if ``url`` matches the exact network allowlist.

    A bare host entry allows only the scheme's default port. Non-default ports
    must be written as ``host:port`` so a policy cannot accidentally allow an
    unrelated service on the same host.
    """

    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port if parts.port is not None else _default_port(parts.scheme)

    for entry in allow_hosts:
        if ":" in entry:
            entry_host, entry_port = entry.rsplit(":", 1)
            if not entry_port.isdigit():
                continue
            if entry_host == host and int(entry_port) == port:
                return True
        elif entry == host and port == _default_port(parts.scheme):
            return True
    return False


def expand_policy_path(pattern: str) -> str:
    """Expand a home-relative policy pattern into the host's POSIX-like form."""

    if pattern.startswith("~/"):
        return policy_path(os.path.expanduser(pattern))
    return pattern


def path_matches(
    path: str | Path,
    patterns: tuple[str, ...],
    *,
    directory: bool = False,
) -> bool:
    """Return True if ``path`` matches any policy glob.

    Policy globs are case-sensitive and use ``/`` separators. For a directory,
    both the directory itself and its trailing-slash form are checked so
    ``/workspace/**`` can match the workspace root as well as its children.
    """

    target = policy_path(path)
    candidates = [target]
    if directory and not target.endswith("/"):
        candidates.append(target + "/")

    for pattern in patterns:
        expanded = expand_policy_path(pattern)
        if any(fnmatch.fnmatchcase(candidate, expanded) for candidate in candidates):
            return True
    return False
