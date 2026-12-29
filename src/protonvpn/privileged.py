"""Client side of the root helper.

Ubuntu Touch has no polkit agent a click app can talk to, so privilege comes
from ``sudo`` with the user's own password (the device unlock PIN/passphrase).
Two rules shape this module:

1. The password is only ever written to a pipe - never to argv, never to a file,
   never to the log.  It is held in memory for the session and can be dropped at
   any time (:meth:`HelperRunner.forget_password`).
2. The helper that runs as root must be a root-owned copy under
   ``/usr/local/lib/protonvpn-ut``.  A click's own files are only as trustworthy
   as the user's home directory, so on first use the helper is installed there
   through sudo and every later run refuses to continue if that copy is writable
   by anyone but root.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import stat
import subprocess

__all__ = ["HelperRunner", "HelperError", "SudoPasswordRequired",
           "SudoPasswordRejected", "INSTALL_DIR", "INSTALLED_HELPER"]

log = logging.getLogger(__name__)

INSTALL_DIR = "/usr/local/lib/protonvpn-ut"
INSTALLED_HELPER = os.path.join(INSTALL_DIR, "helper_root.py")
SUDO = "/usr/bin/sudo"


class HelperError(RuntimeError):
    """The helper ran but reported a failure."""

    def __init__(self, message: str, payload: dict | None = None) -> None:
        super().__init__(message)
        self.payload = payload or {}


class SudoPasswordRequired(HelperError):
    """sudo needs the user's password before anything privileged can happen."""


class SudoPasswordRejected(HelperError):
    """The password given to sudo was wrong."""


class HelperRunner:
    """Runs actions in :mod:`helper_root` as root."""

    def __init__(self, source_helper: str | None = None,
                 install_dir: str = INSTALL_DIR,
                 installed_helper: str = INSTALLED_HELPER,
                 runner=None, require_root_owner: bool = True) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        self.source_helper = source_helper or os.path.join(
            os.path.dirname(here), "helper_root.py")
        self.install_dir = install_dir
        self.installed_helper = installed_helper
        self._password: str | None = None
        self._runner = runner or self._default_runner
        self._installed = False
        # Tests run as an ordinary user, where nothing in /usr/local is owned by
        # root; production always keeps the check on.
        self._require_root_owner = require_root_owner

    # -- password handling -------------------------------------------------

    def set_password(self, password: str | None) -> None:
        self._password = password or None

    def has_password(self) -> bool:
        return bool(self._password)

    def forget_password(self) -> None:
        self._password = None

    # -- low level ---------------------------------------------------------

    @staticmethod
    def _default_runner(argv, stdin_data=None, timeout=120):
        return subprocess.run(argv, input=stdin_data, capture_output=True,
                              text=True, timeout=timeout, check=False)

    def _sudo_argv(self, *args: str) -> list:
        # -n first: if sudo already has a valid ticket we need no password at all.
        base = [SUDO, "-n"]
        if self._password is not None:
            base = [SUDO, "-S", "-p", ""]
        return base + list(args)

    def _run(self, argv: list, stdin_data: bytes | None = None, timeout: int = 120):
        argv = list(argv)
        needs_password_pipe = "-S" in argv
        data = stdin_data or b""
        if needs_password_pipe:
            data = (self._password or "").encode() + b"\n" + data
        result = self._runner(argv, data, timeout)
        stderr = (getattr(result, "stderr", "") or "").lower()
        if getattr(result, "returncode", 1) != 0:
            if "a password is required" in stderr or "a terminal is required" in stderr:
                raise SudoPasswordRequired(
                    "Ubuntu Touch needs your device password to configure the VPN")
            if "incorrect password" in stderr or "sorry, try again" in stderr \
                    or "authentication failure" in stderr:
                self._password = None
                raise SudoPasswordRejected(
                    "That password was not accepted (it is the PIN or passphrase "
                    "you unlock the device with)")
        return result

    def _run_with_password_fallback(self, build_argv, stdin_data: bytes | None = None,
                                    timeout: int = 120):
        """Try passwordless sudo, then with the stored password."""
        saved = self._password
        try:
            self._password = None
            return self._run(build_argv(False), stdin_data, timeout)
        except SudoPasswordRequired:
            if not saved:
                raise
            self._password = saved
            return self._run(build_argv(True), stdin_data, timeout)

    # -- installation ------------------------------------------------------

    def helper_is_trusted(self) -> bool:
        """True if the installed helper exists and is owned by root, untainted."""
        try:
            info = os.stat(self.installed_helper)
        except OSError:
            return False
        if self._require_root_owner and info.st_uid != 0:
            return False
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        return info.st_size > 0

    def ensure_installed(self) -> None:
        """Install the helper to /usr/local/lib/protonvpn-ut (root-owned)."""
        if self._installed or self.helper_is_trusted():
            self._installed = True
            return
        with open(self.source_helper, "rb") as handle:
            content = handle.read()
        os.makedirs(self.install_dir, exist_ok=True)
        staging = os.path.join(self.install_dir, "helper_root.py.new")
        # Write to a staging path we can touch, then move it into place as root.
        try:
            with open(staging, "wb") as handle:
                handle.write(content)
            os.chmod(staging, 0o600)
        except OSError:
            staging = "/tmp/protonvpn-ut-helper.new"
            with open(staging, "wb") as handle:
                handle.write(content)
            os.chmod(staging, 0o600)

        def build(use_password: bool) -> list:
            argv = ([SUDO, "-S", "-p", ""] if use_password else [SUDO, "-n"])
            return argv + [
                "/bin/sh", "-c",
                "install -d -m 0755 -o root -g root {dir} && "
                "install -m 0755 -o root -g root {src} {dst} && "
                "rm -f {src}".format(dir=shlex.quote(self.install_dir),
                                     src=shlex.quote(staging),
                                     dst=shlex.quote(self.installed_helper)),
            ]

        try:
            result = self._run_with_password_fallback(build)
        finally:
            if os.path.exists(staging):
                try:
                    os.unlink(staging)
                except OSError:
                    pass
        if getattr(result, "returncode", 1) != 0:
            raise HelperError("could not install the privileged helper: %s"
                              % (getattr(result, "stderr", "") or "unknown error"))
        if not self.helper_is_trusted():
            raise HelperError("the installed helper is not root-owned; refusing to run")
        self._installed = True

    # -- actions -----------------------------------------------------------

    def call(self, action: str, request: dict | None = None, timeout: int = 180) -> dict:
        """Run ``action`` as root and return its parsed JSON reply."""
        if action not in ("probe", "up", "down", "status"):
            raise ValueError("unknown helper action %r" % action)
        self.ensure_installed()
        payload = json.dumps(request or {}).encode()
        python = "/usr/bin/python3"

        def build(use_password: bool) -> list:
            argv = ([SUDO, "-S", "-p", ""] if use_password else [SUDO, "-n"])
            return argv + [python, self.installed_helper, action]

        result = self._run_with_password_fallback(build, payload, timeout)
        stdout = (getattr(result, "stdout", "") or "").strip()
        if not stdout:
            stderr = (getattr(result, "stderr", "") or "").strip()
            raise HelperError(stderr or "the helper produced no output")
        try:
            parsed = json.loads(stdout.splitlines()[-1])
        except ValueError:
            raise HelperError("the helper produced unreadable output: %s" % stdout[:200])
        if not parsed.get("ok"):
            raise HelperError(parsed.get("error", "the helper refused the request"),
                              parsed)
        return parsed

    def probe(self) -> dict:
        return self.call("probe", {})

    def up(self, config: dict, kill_switch: bool = False, interface: str = "proton0",
           ipv6: bool = True) -> dict:
        return self.call("up", {
            "interface": interface,
            "kill_switch": kill_switch,
            "ipv6": ipv6,
            "config": config,
        })

    def down(self, interface: str = "proton0", ipv6: bool = True) -> dict:
        return self.call("down", {"interface": interface, "ipv6": ipv6})

    def status(self, interface: str = "proton0") -> dict:
        return self.call("status", {"interface": interface})
