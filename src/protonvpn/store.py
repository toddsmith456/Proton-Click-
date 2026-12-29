"""Persistent state: settings, the Proton session and the cached server list.

On Ubuntu Touch a click app may only write inside its own sandbox
(``~/.local/share/<app id>``), which is where everything here lives.  Files that
hold a Proton session are created with mode 0600 - see docs/SECURITY.md for what
that does and does not protect against.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import time

from .api import Session

log = logging.getLogger(__name__)

__all__ = ["Store", "DEFAULTS"]

DEFAULTS = {
    "username": "",
    "kill_switch": True,
    "ipv6": False,
    "port": 0,                # 0 = Proton's preferred port (443)
    "secure_core": False,
    "app_version": "",        # empty = use the version built into the app
    "app_version_effective": "",  # last identity Proton accepted (set at runtime)
    "last_server_id": "",
    "last_server_name": "",
    "auto_connect": False,
    "helper_password_saved": False,
    "onboarding_done": False,
}


def _data_dir() -> str:
    override = os.environ.get("PROTONVPN_DATA_DIR")
    if override:
        return override
    home = os.path.expanduser("~")
    return os.path.join(home, ".local", "share", "protonvpn.ut")


class Store:
    def __init__(self, directory: str | None = None) -> None:
        self.directory = directory or _data_dir()
        self._settings_path = os.path.join(self.directory, "settings.json")
        self._session_path = os.path.join(self.directory, "session.json")
        self._servers_path = os.path.join(self.directory, "servers.json")
        self._profiles_path = os.path.join(self.directory, "imported")
        self._settings = dict(DEFAULTS)
        self._settings.update(self._read(self._settings_path) or {})

    # -- helpers -----------------------------------------------------------

    def _ensure_dir(self) -> None:
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass

    def _read(self, path: str):
        try:
            with open(path) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    def _write(self, path: str, data, mode: int = 0o600) -> None:
        self._ensure_dir()
        directory = os.path.dirname(path)
        handle = tempfile.NamedTemporaryFile(
            "w", dir=directory, delete=False, prefix=".tmp-", suffix=".json")
        try:
            json.dump(data, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        finally:
            handle.close()
        os.chmod(handle.name, mode)
        os.replace(handle.name, path)

    # -- settings ----------------------------------------------------------

    @property
    def settings(self) -> dict:
        return dict(self._settings)

    def get(self, key: str, default=None):
        return self._settings.get(key, DEFAULTS.get(key, default))

    def update(self, **values) -> dict:
        for key, value in values.items():
            if key not in DEFAULTS:
                raise KeyError("unknown setting %r" % key)
            self._settings[key] = value
        self._write(self._settings_path, self._settings, mode=0o600)
        return self.settings

    def reset(self) -> dict:
        self._settings = dict(DEFAULTS)
        self._write(self._settings_path, self._settings, mode=0o600)
        return self.settings

    # -- session -----------------------------------------------------------

    def load_session(self) -> Session | None:
        data = self._read(self._session_path)
        if not data or not data.get("uid"):
            return None
        return Session.from_dict(data)

    def save_session(self, session: Session) -> None:
        self._write(self._session_path, session.as_dict(), mode=0o600)

    def clear_session(self) -> None:
        for path in (self._session_path,):
            try:
                os.unlink(path)
            except OSError:
                pass

    def has_session(self) -> bool:
        return os.path.exists(self._session_path)

    # -- server list cache -------------------------------------------------

    def save_servers(self, payload) -> None:
        self._write(self._servers_path, {"fetched_at": int(time.time()),
                                         "payload": payload}, mode=0o600)

    def load_servers(self) -> tuple:
        data = self._read(self._servers_path)
        if not data:
            return [], 0
        return data.get("payload") or [], int(data.get("fetched_at") or 0)

    # -- imported profiles -------------------------------------------------

    def imported_dir(self) -> str:
        os.makedirs(self._profiles_path, mode=0o700, exist_ok=True)
        return self._profiles_path

    def save_imported_profile(self, name: str, text: str) -> str:
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
        path = os.path.join(self.imported_dir(), safe + ".conf")
        with open(path, "w") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        return path

    def list_imported_profiles(self) -> list:
        directory = self.imported_dir()
        out = []
        for entry in sorted(os.listdir(directory)):
            if not entry.endswith(".conf"):
                continue
            out.append({"name": entry[:-5], "path": os.path.join(directory, entry)})
        return out

    def delete_imported_profile(self, name: str) -> None:
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
        try:
            os.unlink(os.path.join(self.imported_dir(), safe + ".conf"))
        except OSError:
            pass

    def log_path(self) -> str:
        return os.path.join(self.directory, "app.log")
