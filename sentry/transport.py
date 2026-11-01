"""Private broker transport helpers shared by the broker and agent stubs.

The Unix socket is not trusted on its own: another process can create a socket
at the expected path and return a convincing response. Phase 3 therefore uses a
private runtime directory, a per-broker random token stored with mode ``0600``,
and HMAC authentication on both the request and the response. A peer-credential
check on Linux additionally rejects connections from another user.

The token is a shared secret between the broker and the protected agent. The
agent stub reads it from ``AGENTSENTRY_BROKER_TOKEN`` when the launcher provides
it, otherwise from ``<socket>.token``. The broker writes that file next to the
socket and removes it on shutdown.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any

from sentry.contracts import CanonicalizationError, canonicalize

__all__ = [
    "AuthError",
    "auth_digest",
    "default_runtime_dir",
    "default_socket_path",
    "ensure_private_directory",
    "new_token",
    "read_token_file",
    "signed",
    "token_path",
    "verify",
    "write_token_file",
]


class AuthError(ValueError):
    """Raised when a transport token or authenticated message is invalid."""


def default_runtime_dir() -> Path:
    """Return the private runtime directory used when no path is configured."""

    override = os.environ.get("AGENTSENTRY_RUNTIME_DIR")
    if override:
        return Path(override)
    if os.name == "posix":
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        if xdg:
            return Path(xdg) / "agentsentry"
        uid = os.geteuid() if hasattr(os, "geteuid") else os.getpid()
        run_user = Path(f"/run/user/{uid}")
        if run_user.is_dir():
            return run_user / "agentsentry"
        return Path(tempfile.gettempdir()) / f"agentsentry-{uid}"
    return Path(tempfile.gettempdir()) / "agentsentry"


def default_socket_path() -> Path:
    """Return the default broker socket path inside the private runtime dir."""

    override = os.environ.get("AGENTSENTRY_BROKER_SOCKET")
    if override:
        return Path(override)
    return default_runtime_dir() / "broker.sock"


def token_path(socket_path: str | Path) -> Path:
    """Return the token file path associated with ``socket_path``."""

    return Path(str(socket_path) + ".token")


def ensure_private_directory(path: str | Path) -> None:
    """Create ``path`` with owner-only permissions and verify its ownership."""

    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "posix":
        return
    info = directory.stat()
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise AuthError("runtime directory is not owned by the broker user")
    if stat.S_IMODE(info.st_mode) & 0o077:
        os.chmod(directory, 0o700)


def _secure_open(path: Path, flags: int, mode: int = 0o600) -> int:
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, mode)


def write_token_file(path: str | Path, token: str) -> None:
    """Write ``token`` atomically with owner-only permissions."""

    if not isinstance(token, str) or not token:
        raise AuthError("broker token is empty")
    target = Path(path)
    try:
        descriptor = _secure_open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0),
        )
    except OSError as exc:
        raise AuthError("broker token file could not be created") from exc
    try:
        os.write(descriptor, token.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.chmod(target, 0o600)
    except OSError as exc:
        raise AuthError("broker token file permissions could not be set") from exc


def read_token_file(path: str | Path) -> str:
    """Read a token file without following symlinks or accepting broad modes."""

    target = Path(path)
    try:
        descriptor = _secure_open(
            target,
            os.O_RDONLY | getattr(os, "O_BINARY", 0),
        )
    except OSError as exc:
        raise AuthError("broker token file is unavailable") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AuthError("broker token path is not a regular file")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthError("broker token file permissions are too broad")
        data = os.read(descriptor, 4096)
    finally:
        os.close(descriptor)
    try:
        token = data.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise AuthError("broker token file is not valid UTF-8") from exc
    if not token:
        raise AuthError("broker token file is empty")
    return token


def auth_digest(token: str, value: Any) -> str:
    """Return an HMAC-SHA256 over the canonical JSON form of ``value``."""

    if not isinstance(token, str) or not token:
        raise AuthError("broker token is empty")
    try:
        body = canonicalize(value)
    except CanonicalizationError as exc:
        raise AuthError("authenticated value cannot be canonicalized") from exc
    return hmac.new(token.encode("utf-8"), body, hashlib.sha256).hexdigest()


def signed(token: str, value: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``value`` with an ``auth`` HMAC field."""

    if not isinstance(value, dict):
        raise AuthError("signed value must be an object")
    body = dict(value)
    body.pop("auth", None)
    body["auth"] = auth_digest(token, body)
    return body


def verify(token: str, value: Any) -> bool:
    """Return True if ``value`` carries a valid ``auth`` HMAC."""

    if not isinstance(value, dict):
        return False
    supplied = value.get("auth")
    if not isinstance(supplied, str):
        return False
    body = {key: item for key, item in value.items() if key != "auth"}
    try:
        expected = auth_digest(token, body)
    except AuthError:
        return False
    return hmac.compare_digest(supplied, expected)


def new_token() -> str:
    """Return a fresh random token suitable for one broker instance."""

    return secrets.token_hex(32)
