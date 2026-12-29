#!/usr/bin/env python3
"""Static checks on a built .click before it goes anywhere near a phone.

This is the layer that catches "the app does not install" and "the app installs
but will not start": the archive must actually be in the format Ubuntu Touch
accepts (a Debian archive with ``Click-Version: 0.4`` and the click marker), the
manifest must agree with the control fields and the payload, the AppArmor policy
version must suit the framework, every md5sum must match, the bundled userspace
WireGuard binary must be built for the target architecture, and nothing secret
may be inside.

Run it on the artefact you are about to publish:

    python3 tools/verify_click.py dist/protonvpn.ut_1.0.0_arm64.click --arch arm64
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import posixpath
import stat
import sys
import tarfile

CLICK_VERSION = "0.4"

ALLOWED_FRAMEWORKS = {
    "ubuntu-touch-24.04-1.x": "2404.1",
    "ubuntu-touch-24.04-1.x-qml": "2404.1",
    "ubuntu-sdk-20.04": "20.04",
}
# ELF machine -> click architecture name
ELF_MACHINES = {0xB7: "arm64", 0x28: "armhf", 0x3E: "amd64"}
REQUIRED_CONTROL = ("Package", "Version", "Click-Version", "Architecture",
                    "Maintainer", "Installed-Size", "Description")


class Report:
    def __init__(self) -> None:
        self.errors = []
        self.warnings = []
        self.info = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def note(self, message: str) -> None:
        self.info.append(message)

    def render(self) -> str:
        lines = []
        for message in self.info:
            lines.append("  ok    " + message)
        for message in self.warnings:
            lines.append("  warn  " + message)
        for message in self.errors:
            lines.append("  FAIL  " + message)
        return "\n".join(lines)


class ClickError(Exception):
    """The file cannot be read as a click at all."""


def _ar_members(data: bytes) -> list:
    if not data.startswith(b"!<arch>\n"):
        raise ClickError("not an ar archive (a click must be a Debian package; "
                         "a gzipped tar is the pre-0.4 format and will not "
                         "install)")
    members = []
    offset = 8
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) < 60:
            raise ClickError("truncated ar header at %d" % offset)
        name = header[:16].decode("ascii", "replace").strip()
        size_field = header[48:58].decode("ascii", "replace").strip()
        try:
            size = int(size_field)
        except ValueError:
            raise ClickError("bad ar size field %r for %r" % (size_field, name))
        body = data[offset + 60:offset + 60 + size]
        if len(body) != size:
            raise ClickError("truncated ar member %r" % name)
        members.append((name.rstrip("/"), body))
        offset += 60 + size + (size % 2)
    return members


def _tar_entries(data: bytes) -> tuple:
    """(files {name: bytes}, modes {name: int}, members list) of a tar.gz."""
    files, modes, members = {}, {}, []
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as tar:
        for member in tar.getmembers():
            name = posixpath.normpath(member.name)
            if name in (".", ""):
                continue
            members.append(name)
            if member.isfile():
                files[name] = tar.extractfile(member).read()
                modes[name] = member.mode
    return files, modes, members


class Click:
    """A parsed click: control fields, manifest and payload."""

    def __init__(self, path: str) -> None:
        with open(path, "rb") as handle:
            self.raw = handle.read()
        members = dict(_ar_members(self.raw))
        self.member_names = [name for name, _body in _ar_members(self.raw)]
        self.debian_binary = members.get("debian-binary")
        self.click_binary = members.get("_click-binary")
        control_tar = members.get("control.tar.gz")
        data_tar = members.get("data.tar.gz")
        if control_tar is None or data_tar is None:
            raise ClickError("missing control.tar.gz or data.tar.gz")
        control_files, self.control_modes, _ = _tar_entries(control_tar)
        self.payload, self.payload_modes, self.payload_members = _tar_entries(data_tar)
        self.control_text = control_files.get("control", b"").decode("utf-8", "replace")
        self.control = {}
        for line in self.control_text.splitlines():
            if ":" in line and not line.startswith(" "):
                key, _, value = line.partition(":")
                self.control[key.strip()] = value.strip()
        try:
            self.manifest = json.loads(control_files.get("manifest", b"{}"))
        except ValueError:
            self.manifest = None
        self.md5sums = {}
        for line in control_files.get("md5sums", b"").decode("utf-8", "replace").splitlines():
            parts = line.split()
            if len(parts) == 2:
                self.md5sums[parts[1]] = parts[0]
        self.preinst = control_files.get("preinst", b"").decode("utf-8", "replace")

    def has(self, name: str) -> bool:
        return name in self.payload


def elf_architecture(data: bytes) -> str | None:
    if data[:4] != b"\x7fELF" or len(data) < 20:
        return None
    machine = int.from_bytes(data[18:20], "little")
    return ELF_MACHINES.get(machine, "unknown(0x%x)" % machine)


def verify(path: str, expect_arch: str | None = None,
           expect_framework: str | None = None) -> Report:
    report = Report()
    try:
        click = Click(path)
    except (OSError, ClickError, tarfile.TarError, OSError) as exc:
        report.error("cannot read %s: %s" % (os.path.basename(path), exc))
        return report

    # -- container ---------------------------------------------------------
    if click.debian_binary != b"2.0\n":
        report.error("debian-binary member is %r, expected b'2.0\\n'"
                     % (click.debian_binary,))
    if click.click_binary is None:
        report.error("missing _click-binary member: 'click install' will refuse it")
    elif click.click_binary.strip().decode(errors="replace") != CLICK_VERSION:
        report.error("_click-binary is %r, expected %r"
                     % (click.click_binary, CLICK_VERSION + "\n"))
    else:
        report.note("click container version %s" % CLICK_VERSION)
    if click.member_names[:2] != ["debian-binary", "_click-binary"]:
        report.warn("unusual member order: %s" % click.member_names)
    if "click install" not in click.preinst:
        report.warn("preinst does not tell people to use 'click install'")

    # -- control and manifest ---------------------------------------------
    for field in REQUIRED_CONTROL:
        if not click.control.get(field):
            report.error("control is missing %r" % field)
    if click.control.get("Click-Version") != CLICK_VERSION:
        report.error("control Click-Version is %r"
                     % click.control.get("Click-Version"))
    if click.manifest is None:
        report.error("the manifest member is not valid JSON")
        return report

    manifest = click.manifest
    report.note("package %s %s (%s, %s)"
                % (manifest.get("name"), click.control.get("Version"),
                   click.control.get("Architecture"), manifest.get("framework")))
    for key in ("name", "version", "architecture", "framework", "title"):
        if not manifest.get(key):
            report.error("manifest is missing %r" % key)
    if manifest.get("name") != click.control.get("Package"):
        report.error("manifest name %r != control Package %r"
                     % (manifest.get("name"), click.control.get("Package")))
    if manifest.get("architecture") != click.control.get("Architecture"):
        report.error("manifest architecture %r != control Architecture %r"
                     % (manifest.get("architecture"), click.control.get("Architecture")))
    if manifest.get("version") != click.control.get("Version"):
        report.error("manifest version %r != control Version %r"
                     % (manifest.get("version"), click.control.get("Version")))
    if expect_arch and manifest.get("architecture") != expect_arch:
        report.error("architecture is %s, expected %s"
                     % (manifest.get("architecture"), expect_arch))

    framework = manifest.get("framework", "")
    if framework not in ALLOWED_FRAMEWORKS:
        report.warn("unrecognised framework %r" % framework)
    if expect_framework and framework != expect_framework:
        report.error("framework is %s, expected %s" % (framework, expect_framework))

    # -- hooks -------------------------------------------------------------
    hooks = manifest.get("hooks") or {}
    if not hooks:
        report.error("manifest declares no hooks")
    for hook_name, hook in hooks.items():
        for key in ("apparmor", "desktop"):
            target = hook.get(key)
            if target is None:
                continue
            if not click.has(target):
                report.error("hook %s.%s points at missing payload file %s"
                             % (hook_name, key, target))
        apparmor_name = hook.get("apparmor")
        if apparmor_name and click.has(apparmor_name):
            try:
                policy = json.loads(click.payload[apparmor_name].decode())
            except ValueError:
                report.error("%s is not valid JSON" % apparmor_name)
                policy = {}
            expected_policy = ALLOWED_FRAMEWORKS.get(framework)
            if expected_policy and policy.get("policy_version") != expected_policy:
                report.error("policy_version is %r but framework %s needs %r"
                             % (policy.get("policy_version"), framework,
                                expected_policy))
            if policy.get("template") not in ("unconfined", "default"):
                report.warn("unexpected AppArmor template %r"
                            % policy.get("template"))
            elif policy.get("template") == "unconfined":
                report.note("AppArmor template: unconfined (full system access)")

    # -- desktop entry -----------------------------------------------------
    desktop_name = (hooks.get("protonvpn") or {}).get("desktop")
    if desktop_name and click.has(desktop_name):
        desktop = click.payload[desktop_name].decode("utf-8", "replace")
        if "[Desktop Entry]" not in desktop:
            report.error("%s is not a desktop entry" % desktop_name)
        for key in ("Name=", "Exec=", "Type=Application", "X-Lomiri-Touch=true"):
            if key not in desktop:
                report.error("%s is missing %s" % (desktop_name, key))
        exec_line = next((line for line in desktop.splitlines()
                          if line.startswith("Exec=")), "")
        qml_argument = next((part for part in exec_line[len("Exec="):].split()
                             if part.endswith(".qml")), None)
        if qml_argument and not click.has(qml_argument):
            report.error("desktop Exec refers to missing %s" % qml_argument)
        icon_line = next((line for line in desktop.splitlines()
                          if line.startswith("Icon=")), "")
        icon = icon_line[len("Icon="):].strip()
        if icon and not click.has(icon):
            report.error("desktop Icon refers to missing %s" % icon)
        report.note("desktop entry: %s" % (qml_argument or "exec resolved"))

    # -- payload -----------------------------------------------------------
    for needed in ("src/backend.py", "src/protonvpn/__init__.py",
                   "src/helper_root.py", "qml/Main.qml"):
        if not click.has(needed):
            report.error("payload is missing %s" % needed)

    if not click.md5sums:
        report.error("control has no md5sums")
    else:
        mismatched = 0
        for name, expected in click.md5sums.items():
            data = click.payload.get(name)
            if data is None:
                report.error("md5sums lists %s but the payload has no such file" % name)
                continue
            if hashlib.md5(data).hexdigest() != expected:
                mismatched += 1
                if mismatched <= 3:
                    report.error("md5 mismatch for %s" % name)
        extra = set(click.payload) - set(click.md5sums)
        for name in sorted(extra)[:3]:
            report.error("payload file %s is not listed in md5sums" % name)
        if not mismatched and not extra:
            report.note("md5sums match all %d payload files" % len(click.payload))

    # -- vendored binaries -------------------------------------------------
    binaries = [name for name in click.payload if name.startswith("src/vendor/")]
    for name in binaries:
        arch = elf_architecture(click.payload[name])
        if arch is None:
            report.error("%s is not an ELF binary" % name)
        elif arch != manifest.get("architecture"):
            report.error("%s is built for %s but the click is %s"
                         % (name, arch, manifest.get("architecture")))
        elif stat.S_IMODE(click.payload_modes.get(name, 0)) & 0o111 == 0:
            report.error("%s is not executable" % name)
        else:
            report.note("%s -> %s, executable" % (name, arch))
    expected_binary = "src/vendor/wireguard-go-%s" % manifest.get("architecture")
    if expected_binary not in click.payload:
        report.warn("no userspace WireGuard binary (%s): devices without kernel "
                    "WireGuard cannot connect" % expected_binary)
    for other in ("arm64", "armhf", "amd64"):
        stray = "src/vendor/wireguard-go-%s" % other
        if stray in click.payload and stray != expected_binary:
            report.error("payload ships %s as well as %s" % (stray, expected_binary))

    # -- hygiene -----------------------------------------------------------
    for name, data in click.payload.items():
        if name.endswith(".pyc") or "__pycache__" in name:
            report.error("%s should not be packaged" % name)
        if b"BEGIN RSA PRIVATE KEY" in data or b"BEGIN OPENSSH PRIVATE KEY" in data:
            report.error("%s contains a private key" % name)
        if b"/home/user/" in data and name.endswith((".py", ".qml")):
            report.warn("%s contains a build-machine path" % name)
        if stat.S_IMODE(click.payload_modes.get(name, 0)) & stat.S_IWOTH:
            report.error("%s is world writable" % name)
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("click")
    parser.add_argument("--arch", default=None)
    parser.add_argument("--framework", default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    report = verify(args.click, args.arch, args.framework)
    if not args.quiet:
        print("verifying %s" % os.path.basename(args.click))
        print(report.render())
    if report.errors:
        print("\n%d problem(s) found" % len(report.errors))
        return 1
    print("\nclick looks installable" + (" (with %d warning(s))"
                                         % len(report.warnings)
                                         if report.warnings else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
