#!/usr/bin/env python3
"""Static checks on a built .click before it goes anywhere near a phone.

Catches the mistakes that otherwise only show up as "app does not start":
a manifest that disagrees with the archive, an AppArmor hook pointing at a
missing file, a userspace WireGuard binary built for the wrong architecture, a
desktop file whose Exec does not exist, or the wrong framework for the device.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tarfile

REQUIRED_ENTRIES = ("manifest.json", "control")
ALLOWED_FRAMEWORKS = {
    "ubuntu-touch-24.04-1.x": "2404.1",
    "ubuntu-touch-24.04-1.x-qml": "2404.1",
    "ubuntu-sdk-20.04": "20.04",
}
# ELF machine -> click architecture name
ELF_MACHINES = {0xB7: "arm64", 0x28: "armhf", 0x3E: "amd64"}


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


def elf_architecture(data: bytes) -> str | None:
    if data[:4] != b"\x7fELF":
        return None
    if len(data) < 20:
        return None
    machine = int.from_bytes(data[18:20], "little")
    return ELF_MACHINES.get(machine, "unknown(0x%x)" % machine)


def verify(path: str, expect_arch: str | None = None,
           expect_framework: str | None = None) -> Report:
    report = Report()
    try:
        tar = tarfile.open(path, "r:gz")
    except (OSError, tarfile.TarError) as exc:
        report.error("cannot open %s: %s" % (path, exc))
        return report

    names = set()
    contents = {}
    for member in tar.getmembers():
        names.add(member.name)
        if member.isfile():
            contents[member.name] = tar.extractfile(member).read()

    for required in REQUIRED_ENTRIES:
        if required not in names:
            report.error("missing %s" % required)
    if report.errors:
        return report

    manifest = json.loads(contents["manifest.json"].decode())
    report.note("package %s %s (%s)" % (manifest.get("name"),
                                        manifest.get("version"),
                                        manifest.get("architecture")))

    # manifest vs archive
    for key in ("name", "version", "architecture", "framework", "title"):
        if not manifest.get(key):
            report.error("manifest is missing %r" % key)
    if expect_arch and manifest.get("architecture") != expect_arch:
        report.error("manifest architecture is %s, expected %s"
                     % (manifest.get("architecture"), expect_arch))

    framework = manifest.get("framework", "")
    if framework not in ALLOWED_FRAMEWORKS:
        report.warn("unrecognised framework %r" % framework)
    if expect_framework and framework != expect_framework:
        report.error("manifest framework is %s, expected %s"
                     % (framework, expect_framework))

    # hooks
    for hook_name, hook in (manifest.get("hooks") or {}).items():
        for key in ("apparmor", "desktop"):
            target = hook.get(key)
            if target is None:
                continue
            if target not in names:
                report.error("hook %s.%s points at missing %s"
                             % (hook_name, key, target))
        apparmor_name = hook.get("apparmor")
        if apparmor_name and apparmor_name in contents:
            try:
                policy = json.loads(contents[apparmor_name].decode())
            except ValueError:
                report.error("%s is not valid JSON" % apparmor_name)
                continue
            expected_policy = ALLOWED_FRAMEWORKS.get(framework)
            if expected_policy and policy.get("policy_version") != expected_policy:
                report.error("policy_version is %r, framework %s needs %r"
                             % (policy.get("policy_version"), framework,
                                expected_policy))
            if policy.get("template") not in ("unconfined", "default"):
                report.warn("unexpected AppArmor template %r"
                            % policy.get("template"))

    # desktop file
    desktop_name = (manifest.get("hooks", {}).get("protonvpn", {})
                    .get("desktop"))
    if desktop_name and desktop_name in contents:
        desktop = contents[desktop_name].decode()
        if "[Desktop Entry]" not in desktop:
            report.error("%s is not a desktop entry" % desktop_name)
        for key in ("Name=", "Exec=", "Type=Application", "X-Lomiri-Touch=true"):
            if key not in desktop:
                report.error("%s is missing %s" % (desktop_name, key))
        exec_line = next((line for line in desktop.splitlines()
                          if line.startswith("Exec=")), "")
        parts = exec_line[len("Exec="):].split()
        qml_argument = next((part for part in parts if part.endswith(".qml")), None)
        if qml_argument and qml_argument not in names:
            report.error("desktop Exec refers to missing %s" % qml_argument)
        icon_line = next((line for line in desktop.splitlines()
                          if line.startswith("Icon=")), "")
        icon = icon_line[len("Icon="):].strip()
        if icon and icon not in names:
            report.error("desktop Icon refers to missing %s" % icon)

    # python backend importable layout
    for needed in ("src/backend.py", "src/protonvpn/__init__.py",
                   "src/helper_root.py", "qml/Main.qml"):
        if needed not in names:
            report.error("missing %s" % needed)

    # vendored binaries: right architecture, no stray ones
    binaries = [name for name in names if name.startswith("src/vendor/")]
    for name in binaries:
        arch = elf_architecture(contents[name])
        if arch is None:
            report.error("%s is not an ELF binary" % name)
        elif arch != manifest.get("architecture"):
            report.error("%s is built for %s but the click is %s"
                         % (name, arch, manifest.get("architecture")))
        else:
            report.note("%s -> %s" % (name, arch))
    expected_binaries = {"src/vendor/wireguard-go-%s" % manifest.get("architecture")}
    for missing in expected_binaries - set(binaries):
        report.warn("no userspace WireGuard binary (%s); devices without kernel "
                    "WireGuard will not be able to connect" % missing)

    # nothing secret, nothing compiled for the build machine
    for name, data in contents.items():
        if name.endswith(".pyc") or "__pycache__" in name:
            report.error("%s should not be packaged" % name)
        if b"BEGIN RSA PRIVATE KEY" in data or b"BEGIN OPENSSH PRIVATE KEY" in data:
            report.error("%s contains a private key" % name)
        if b"/home/user/" in data and name.endswith((".py", ".qml")):
            report.warn("%s contains a build-machine path" % name)

    # sanity: file modes
    for member in tar.getmembers():
        if member.name.endswith("helper_root.py") and member.mode & stat.S_IWOTH:
            report.error("helper_root.py is world writable")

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
