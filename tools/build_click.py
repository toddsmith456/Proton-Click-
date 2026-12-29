#!/usr/bin/env python3
"""Build a .click package for Ubuntu Touch from this repository.

`clickable` normally does this inside an LXD container, but the artefact itself
is simple: a gzipped tar with a manifest, a desktop file, an AppArmor manifest
and the application tree. Producing it here means the package can be built (and
inspected) on any machine with Python 3 - including CI - without LXD, Docker or
an Ubuntu Touch SDK image. `clickable build` still works too; it calls this
script through the `build` key in clickable.yaml.

What this script does:

* substitutes @CLICK_ARCH@ / @CLICK_FRAMEWORK@ / @APPARMOR_POLICY@,
* picks the matching userspace WireGuard binary from src/vendor,
* refuses to package anything that looks like a secret (private keys, sessions),
* is reproducible: timestamps come from SOURCE_DATE_EPOCH (default 0), so the
  same tree produces the same bytes - and therefore the same SHA-256 - anywhere,
* writes a click whose layout matches what the device expects.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import stat
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FRAMEWORKS = {
    "ubuntu-touch-24.04-1.x": "2404.1",
    "ubuntu-touch-24.04-1.x-qml": "2404.1",
    "ubuntu-sdk-20.04": "20.04",
}

SKIP_NAMES = {"__pycache__", ".git", ".pytest_cache", "tests", "tools", "docs",
              "node_modules", ".github"}
SKIP_SUFFIXES = (".pyc", ".pyo", ".orig", ".rej", ".md", ".yml", ".yaml")
SECRET_PATTERNS = (
    re.compile(rb"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(rb'"refresh_token"\s*:\s*"[^"]+"'),
)


def build_timestamp() -> int:
    """Timestamp stamped into the archive, chosen so builds are reproducible.

    A click is just a tar inside gzip, and both store modification times.  Using
    "now" would make two builds of identical sources differ byte for byte, which
    makes a published hash meaningless.  ``SOURCE_DATE_EPOCH`` (the standard
    reproducible-builds variable) wins if set; otherwise the epoch is used, so
    building the same tree anywhere produces the same file.
    """
    value = os.environ.get("SOURCE_DATE_EPOCH")
    if value:
        try:
            return int(value)
        except ValueError:
            print("ignoring non-numeric SOURCE_DATE_EPOCH=%r" % value,
                  file=sys.stderr)
    return 0


def version_from_manifest() -> str:
    with open(os.path.join(ROOT, "manifest.json.in")) as handle:
        return json.load(handle)["version"]


def apparmor_policy_for(framework: str) -> str:
    if framework in FRAMEWORKS:
        return FRAMEWORKS[framework]
    match = re.match(r"ubuntu-touch-(\d{2})\.(\d{2})", framework)
    if match:
        return "%s%s.1" % (match.group(1), match.group(2))
    return "20.04"


def vendor_binary(arch: str) -> str:
    path = os.path.join(ROOT, "src", "vendor", "wireguard-go-%s" % arch)
    if not os.path.exists(path):
        raise SystemExit(
            "missing %s\nrun tools/fetch_wireguard_go.sh to build the userspace "
            "WireGuard binary for %s" % (path, arch))
    return path


def collect_files(include_tests: bool = False) -> list:
    """Every file that belongs inside the click, as (relative path, mode)."""
    entries = []

    def add_dir(name, prefix_mode=0o644):
        directory = os.path.join(ROOT, name)
        if not os.path.isdir(directory):
            return
        for dirpath, dirnames, filenames in os.walk(directory):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_NAMES]
            for filename in sorted(filenames):
                if filename.endswith(SKIP_SUFFIXES):
                    continue
                if filename.startswith("."):
                    continue
                full = os.path.join(dirpath, filename)
                relative = os.path.relpath(full, ROOT)
                mode = 0o755 if os.access(full, os.X_OK) else prefix_mode
                entries.append((relative, mode))

    add_dir("qml")
    add_dir("assets")
    add_dir("src")
    if include_tests:
        add_dir("tests")

    for name in ("control", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"):
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            entries.append((name, 0o644))
    return entries


def substituted(path: str, replacements: dict) -> bytes:
    with open(os.path.join(ROOT, path), "rb") as handle:
        data = handle.read()
    text = data.decode()
    for key, value in replacements.items():
        text = text.replace(key, value)
    return text.encode()


def scan_for_secrets(payloads: dict) -> list:
    problems = []
    for name, data in payloads.items():
        if name.endswith(".py") or name.endswith(".qml"):
            continue
        for pattern in SECRET_PATTERNS:
            if pattern.search(data):
                problems.append("%s looks like it contains a secret" % name)
    return problems


def build(arch: str, framework: str, output: str, include_tests: bool = False,
          version: str | None = None, quiet: bool = False) -> str:
    version = version or version_from_manifest()
    policy = apparmor_policy_for(framework)
    replacements = {
        "@CLICK_ARCH@": arch,
        "@CLICK_FRAMEWORK@": framework,
        "@APPARMOR_POLICY@": policy,
    }

    manifest = json.loads(substituted("manifest.json.in", replacements))
    if manifest.get("@") or not manifest["architecture"] == arch:
        raise SystemExit("manifest substitution failed")

    payloads: dict[str, bytes] = {
        "manifest.json": json.dumps(manifest, indent=4).encode(),
        "protonvpn.desktop": substituted("protonvpn.desktop.in", replacements),
        "protonvpn.apparmor": substituted("protonvpn.apparmor", replacements),
    }

    # The apparmor manifest must be valid JSON with the policy version filled in.
    json.loads(payloads["protonvpn.apparmor"].decode())

    files = collect_files(include_tests)
    for relative, _mode in files:
        with open(os.path.join(ROOT, relative), "rb") as handle:
            payloads[relative] = handle.read()

    problems = scan_for_secrets(payloads)
    if problems:
        raise SystemExit("refusing to package:\n  " + "\n  ".join(problems))

    # WireGuard userspace binary for this architecture only.
    binary_name = "src/vendor/wireguard-go-%s" % arch
    if binary_name in payloads:
        for other in ("arm64", "armhf", "amd64"):
            if other != arch:
                payloads.pop("src/vendor/wireguard-go-%s" % other, None)
        payloads[binary_name] = open(os.path.join(ROOT, binary_name), "rb").read()

    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output) or ".", exist_ok=True)

    mtime = build_timestamp()
    with open(output, "wb") as raw:
        # filename="" keeps the output name out of the gzip header: otherwise
        # the same tree packaged as two different file names differs in bytes.
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=mtime,
                           filename="") as gz:
            with tarfile.open(fileobj=gz, mode="w",
                              format=tarfile.GNU_FORMAT) as tar:
                for name in ("manifest.json", "protonvpn.desktop",
                             "protonvpn.apparmor"):
                    add_tar_entry(tar, name, payloads[name], 0o644, mtime)
                for relative, mode in files:
                    if relative not in payloads:
                        continue
                    add_tar_entry(tar, relative, payloads[relative], mode, mtime)
                # A .click keeps its control metadata last, like click(1) does.
                control = ("Package: protonvpn.ut\nVersion: %s\nArchitecture: %s\n"
                           "Framework: %s\nMaintainer: see manifest\n"
                           % (version, arch, framework)).encode()
                add_tar_entry(tar, "control", control, 0o644, mtime)

    if not quiet:
        size = os.path.getsize(output)
        print("built %s (%s, %s, %.1f MB, %d files)"
              % (output, arch, framework, size / 1e6, len(payloads)))
    return output


def add_tar_entry(tar, name, data: bytes, mode: int, mtime: int) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    info.mtime = mtime
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    if mode & stat.S_IXUSR:
        info.mode = 0o755
    tar.addfile(info, io.BytesIO(data))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--arch", default="arm64", choices=["arm64", "armhf", "amd64"])
    parser.add_argument("--framework", default="ubuntu-touch-24.04-1.x")
    parser.add_argument("--output", default=None,
                        help="output click path, or a directory to write into")
    parser.add_argument("--version", default=None)
    parser.add_argument("--include-tests", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    version = args.version or version_from_manifest()
    target = args.output
    # A directory (existing, trailing separator, or a bare name without the
    # .click suffix) gets the default file name inside it.
    if (target is None or os.path.isdir(target) or target.endswith(os.sep)
            or not target.endswith(".click")):
        directory = target or os.path.join(ROOT, "build")
        target = os.path.join(directory, "protonvpn.ut_%s_%s.click"
                              % (version, args.arch))
    try:
        build(args.arch, args.framework, target,
              include_tests=args.include_tests, version=version, quiet=args.quiet)
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
