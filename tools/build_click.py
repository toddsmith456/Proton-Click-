#!/usr/bin/env python3
"""Build a .click package for Ubuntu Touch from this repository.

`clickable` normally does this inside an LXD container, but the artefact itself
is a known quantity, and producing it here means the package can be built (and
inspected) on any machine with Python 3 - including CI - without LXD, Docker or
an Ubuntu Touch SDK image. `clickable build` still works too; it calls this
script through the `build` key in clickable.yaml.

The container is *not* a plain tarball. Since click 0.4 a click is a Debian
archive (`!<arch>`) in which the click-specific bits moved into the control
tarball, and that is the only form `click install` / `pkcon install-local`
accepts on Ubuntu Touch:

    debian-binary       "2.0\\n"
    _click-binary       "0.4\\n"          <- marks the archive as a click
    control.tar.gz      control, manifest, md5sums, preinst
    data.tar.gz         the application tree

`control` carries the usual Debian fields plus ``Click-Version: 0.4``; the JSON
manifest lives beside it rather than in the payload. Getting this wrong produces
a file that looks like a click and installs nowhere, which is exactly what the
old tar.gz output of this script did.

What this script also does:

* substitutes @CLICK_ARCH@ / @CLICK_FRAMEWORK@ / @APPARMOR_POLICY@,
* ships only the userspace WireGuard binary for the target architecture,
* writes md5sums for the payload,
* refuses to package anything that looks like a secret (private keys, sessions),
* is reproducible: timestamps come from SOURCE_DATE_EPOCH (default 0), so the
  same tree produces the same bytes - and therefore the same SHA-256 - anywhere.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CLICK_VERSION = "0.4"

FRAMEWORKS = {
    "ubuntu-touch-24.04-1.x": "2404.1",
    "ubuntu-touch-24.04-1.x-qml": "2404.1",
    "ubuntu-sdk-20.04": "20.04",
}

SKIP_NAMES = {"__pycache__", ".git", ".pytest_cache", "tests", "tools", "docs",
              "node_modules", ".github", "build", "dist"}
SKIP_SUFFIXES = (".pyc", ".pyo", ".orig", ".rej", ".md", ".yml", ".yaml")
SECRET_PATTERNS = (
    re.compile(rb"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(rb'"refresh_token"\s*:\s*"[^"]+"'),
)

PREINST = (b"#! /bin/sh\n"
           b"echo \"Click packages may not be installed directly using dpkg.\"\n"
           b"echo \"Use 'click install' instead.\"\n"
           b"exit 1\n")


def build_timestamp() -> int:
    """Timestamp stamped into the archive, chosen so builds are reproducible.

    Both tar and ar store modification times; using "now" would make two builds
    of identical sources differ byte for byte, which makes a published hash
    meaningless. ``SOURCE_DATE_EPOCH`` (the standard reproducible-builds
    variable) wins if set; otherwise the epoch is used.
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
    """Every file that belongs in the payload, as (relative path, mode)."""
    entries = []

    def add_dir(name):
        directory = os.path.join(ROOT, name)
        if not os.path.isdir(directory):
            return
        for dirpath, dirnames, filenames in os.walk(directory):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_NAMES]
            for filename in sorted(filenames):
                if filename.endswith(SKIP_SUFFIXES) or filename.startswith("."):
                    continue
                full = os.path.join(dirpath, filename)
                relative = os.path.relpath(full, ROOT)
                mode = 0o755 if os.access(full, os.X_OK) else 0o644
                entries.append((relative, mode))

    add_dir("qml")
    add_dir("assets")
    add_dir("src")
    if include_tests:
        add_dir("tests")

    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"):
        if os.path.exists(os.path.join(ROOT, name)):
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


# -- container writing -----------------------------------------------------

def _tar_gz(entries, mtime: int) -> bytes:
    """A gzipped tar of ``entries`` = [(name, data, mode)], reproducibly."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=mtime,
                       filename="") as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
            root = tarfile.TarInfo(name="./")
            root.type = tarfile.DIRTYPE
            root.mode = 0o755
            root.mtime = mtime
            root.uid = root.gid = 0
            root.uname = root.gname = "root"
            tar.addfile(root)
            for name, data, mode in entries:
                info = tarfile.TarInfo(name="./" + name)
                info.size = len(data)
                info.mode = mode
                info.mtime = mtime
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _ar(members, mtime: int) -> bytes:
    """Assemble an ar(5) archive in the same shape dpkg-deb produces."""
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, data in members:
        header = ("%-16s%-12s%-6s%-6s%-8s%-10s`\n" % (
            name, mtime, "0", "0", "100644", len(data))).encode("ascii")
        assert len(header) == 60
        out.write(header)
        out.write(data)
        if len(data) % 2:
            out.write(b"\n")
    return out.getvalue()


def _control_text(manifest: dict, installed_kb: int) -> bytes:
    return ("Package: %s\n"
            "Version: %s\n"
            "Click-Version: %s\n"
            "Architecture: %s\n"
            "Maintainer: %s\n"
            "Installed-Size: %d\n"
            "Description: %s\n" % (
                manifest["name"], manifest["version"], CLICK_VERSION,
                manifest["architecture"], manifest["maintainer"],
                installed_kb, manifest["description"])).encode()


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
    if manifest["architecture"] != arch:
        raise SystemExit("manifest substitution failed")
    manifest["version"] = version

    # The AppArmor manifest must be valid JSON with the policy version filled in,
    # because a broken one makes the click uninstallable at install time.
    json.loads(substituted("protonvpn.apparmor", replacements).decode())

    payloads = {}
    files = collect_files(include_tests)
    for relative, _mode in files:
        with open(os.path.join(ROOT, relative), "rb") as handle:
            payloads[relative] = handle.read()

    problems = scan_for_secrets(payloads)
    if problems:
        raise SystemExit("refusing to package:\n  " + "\n  ".join(problems))

    # The desktop file and AppArmor manifest are addressed by the click manifest,
    # so they go in the payload; the payload ships one architecture's binary.
    for name in ("protonvpn.desktop", "protonvpn.apparmor"):
        source = name.replace("protonvpn.desktop", "protonvpn.desktop.in")
        payloads[name] = substituted(source, replacements)
        files.append((name, 0o644))

    wanted = "src/vendor/wireguard-go-%s" % arch
    for other in ("arm64", "armhf", "amd64"):
        candidate = "src/vendor/wireguard-go-%s" % other
        if candidate in payloads and candidate != wanted:
            payloads.pop(candidate, None)
            files = [entry for entry in files if entry[0] != candidate]
    if wanted not in payloads:
        raise SystemExit("refusing to build: %s is missing" % wanted)

    files.sort(key=lambda entry: entry[0])

    mtime = build_timestamp()
    data_entries = [(name, payloads[name], mode) for name, mode in files]
    data_tar = _tar_gz(data_entries, mtime)

    sums = "".join("%s  %s\n" % (hashlib.md5(data).hexdigest(), name)
                   for name, data, _mode in data_entries).encode()
    installed_kb = int(sum(len(data) for _n, data, _m in data_entries) / 1024) + 1

    control_tar = _tar_gz([
        ("control", _control_text(manifest, installed_kb), 0o644),
        ("manifest", json.dumps(manifest, indent=4, sort_keys=True).encode()
         + b"\n", 0o644),
        ("md5sums", sums, 0o644),
        ("preinst", PREINST, 0o755),
    ], mtime)

    click = _ar([
        ("debian-binary", b"2.0\n"),
        ("_click-binary", (CLICK_VERSION + "\n").encode()),
        ("control.tar.gz", control_tar),
        ("data.tar.gz", data_tar),
    ], mtime)

    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output) or ".", exist_ok=True)
    with open(output, "wb") as handle:
        handle.write(click)

    if not quiet:
        print("built %s (%s, %s click %s, %.1f MB, %d files)"
              % (output, arch, framework, CLICK_VERSION, len(click) / 1e6,
                 len(data_entries)))
    return output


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
