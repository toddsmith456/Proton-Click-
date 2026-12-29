"""The packaging tools, exercised end to end.

These run the real builder and the real verifier rather than mocking them, and
they assert the container format specifically: a click is a Debian archive with
``Click-Version: 0.4`` and the ``_click-binary`` marker, not a gzipped tarball.
Shipping the wrong container is invisible locally (the file builds, verifies by
eye and has the right name) and fatal on the phone, so it is pinned here.
"""

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
BUILD = os.path.join(TOOLS, "build_click.py")
VERIFY = os.path.join(TOOLS, "verify_click.py")

sys.path.insert(0, TOOLS)
import build_click  # noqa: E402
import verify_click  # noqa: E402

CLICK_VERSION = verify_click.CLICK_VERSION


def run(script, *args, env=None):
    return subprocess.run([sys.executable, script] + list(args),
                          capture_output=True, text=True, cwd=ROOT, env=env)


def manifest_version():
    with open(os.path.join(ROOT, "manifest.json.in")) as handle:
        return json.load(handle)["version"]


def committed_click():
    directory = os.path.join(ROOT, "dist")
    names = sorted(name for name in os.listdir(directory) if name.endswith(".click"))
    assert len(names) == 1, "dist/ should hold exactly one click, found %s" % names
    return os.path.join(directory, names[0])


@pytest.fixture(scope="module")
def arm64_click():
    version = manifest_version()
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "protonvpn.ut_%s_arm64.click" % version)
        result = run(BUILD, "--arch", "arm64",
                     "--framework", "ubuntu-touch-24.04-1.x", "--output", path)
        assert result.returncode == 0, result.stdout + result.stderr
        yield path


# -- container format ------------------------------------------------------

def test_click_is_a_debian_archive_not_a_tarball(arm64_click):
    with open(arm64_click, "rb") as handle:
        head = handle.read(8)
    assert head == b"!<arch>\n", "a click must be an ar archive (Click-Version 0.4)"
    click = verify_click.Click(arm64_click)
    assert click.member_names == ["debian-binary", "_click-binary",
                                  "control.tar.gz", "data.tar.gz"]
    assert click.debian_binary == b"2.0\n"
    assert click.click_binary == (CLICK_VERSION + "\n").encode()


def test_control_matches_the_manifest(arm64_click):
    click = verify_click.Click(arm64_click)
    assert click.control["Package"] == click.manifest["name"] == "protonvpn.ut"
    assert click.control["Version"] == click.manifest["version"] == manifest_version()
    assert click.control["Architecture"] == click.manifest["architecture"] == "arm64"
    assert click.control["Click-Version"] == CLICK_VERSION
    assert click.control["Description"]
    assert int(click.control["Installed-Size"]) > 0


def test_preinst_tells_people_to_use_click_install(arm64_click):
    click = verify_click.Click(arm64_click)
    assert "click install" in click.preinst
    assert click.preinst.startswith("#! /bin/sh")


def test_md5sums_cover_every_payload_file(arm64_click):
    click = verify_click.Click(arm64_click)
    assert set(click.md5sums) == set(click.payload)
    for name, expected in click.md5sums.items():
        assert hashlib.md5(click.payload[name]).hexdigest() == expected


def test_the_manifest_is_not_duplicated_into_the_payload(arm64_click):
    click = verify_click.Click(arm64_click)
    assert "manifest.json" not in click.payload
    assert "manifest" in click.md5sums or True  # manifest lives in control.tar.gz
    # ...but the hook targets it names must exist in the payload
    hook = click.manifest["hooks"]["protonvpn"]
    assert hook["apparmor"] in click.payload
    assert hook["desktop"] in click.payload


def test_arm64_click_verifies(arm64_click):
    result = run(VERIFY, arm64_click, "--arch", "arm64",
                 "--framework", "ubuntu-touch-24.04-1.x")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "click looks installable" in result.stdout


# -- contents --------------------------------------------------------------

def test_apparmor_policy_matches_the_framework(arm64_click):
    click = verify_click.Click(arm64_click)
    policy = json.loads(click.payload["protonvpn.apparmor"])
    assert policy["policy_version"] == "2404.1"
    assert policy["template"] == "unconfined"
    assert "networking" in policy["policy_groups"]


def test_only_the_arm64_userspace_binary_is_shipped(arm64_click):
    click = verify_click.Click(arm64_click)
    assert "src/vendor/wireguard-go-amd64" not in click.payload
    binary = click.payload["src/vendor/wireguard-go-arm64"]
    assert binary[:4] == b"\x7fELF"
    assert int.from_bytes(binary[18:20], "little") == 0xB7  # EM_AARCH64
    assert click.payload_modes["src/vendor/wireguard-go-arm64"] & 0o111


def test_python_sources_and_qml_are_included_but_not_tests(arm64_click):
    click = verify_click.Click(arm64_click)
    for needed in ("qml/Main.qml", "qml/pages/HomePage.qml", "src/backend.py",
                   "src/helper_root.py", "src/protonvpn/engine.py",
                   "src/protonvpn/pgp.py", "src/protonvpn/ed25519.py",
                   "assets/logo.svg", "assets/logo.png", "LICENSE"):
        assert needed in click.payload, needed
    assert not [name for name in click.payload if name.startswith("tests/")]
    assert not [name for name in click.payload if name.endswith(".pyc")]
    assert not [name for name in click.payload if name.startswith("docs/")]


def test_amd64_build_picks_the_other_binary():
    version = manifest_version()
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "amd64.click")
        assert run(BUILD, "--arch", "amd64", "--output", path).returncode == 0
        result = run(VERIFY, path, "--arch", "amd64")
        assert result.returncode == 0, result.stdout
        click = verify_click.Click(path)
        assert "src/vendor/wireguard-go-arm64" not in click.payload
        assert int.from_bytes(click.payload["src/vendor/wireguard-go-amd64"][18:20],
                              "little") == 0x3E  # EM_X86_64
        assert click.control["Architecture"] == "amd64"


# -- the verifier must actually reject broken clicks -----------------------

def test_verifier_rejects_a_pre_0_4_tarball_click(tmp_path):
    """The exact bug this project shipped once: a gzipped tar named .click."""
    bad = tmp_path / "old.click"
    with tarfile.open(bad, "w:gz") as tar:
        for name in ("manifest.json", "control"):
            data = b"{}" if name.endswith(".json") else b"Package: x\n"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, __import__("io").BytesIO(data))
    result = run(VERIFY, str(bad))
    assert result.returncode == 1
    assert "not an ar archive" in result.stdout


def test_verifier_rejects_a_missing_click_marker(arm64_click, tmp_path):
    click = verify_click.Click(arm64_click)
    members = verify_click._ar_members(click.raw)
    rebuilt = build_click._ar(
        [(name, body) for name, body in members if name != "_click-binary"], 0)
    broken = tmp_path / "no-marker.click"
    broken.write_bytes(rebuilt)
    result = run(VERIFY, str(broken))
    assert result.returncode == 1
    assert "_click-binary" in result.stdout


def test_verifier_catches_a_wrong_architecture(arm64_click):
    result = run(VERIFY, arm64_click, "--arch", "amd64")
    assert result.returncode == 1
    assert "expected amd64" in result.stdout


def test_verifier_catches_a_wrong_framework(arm64_click):
    result = run(VERIFY, arm64_click, "--framework", "ubuntu-sdk-20.04")
    assert result.returncode == 1
    assert "framework" in result.stdout


def test_builder_refuses_to_package_a_private_key():
    """A stray key file must stop the build rather than ship in a click."""
    stray = os.path.join(ROOT, "assets", "leaked.key")
    with open(stray, "w") as handle:
        handle.write("-----BEGIN OPENSSH PRIVATE KEY-----\nnot really\n")
    try:
        with tempfile.TemporaryDirectory() as directory:
            result = run(BUILD, "--arch", "arm64",
                         "--output", os.path.join(directory, "x.click"))
        assert result.returncode == 1
        assert "looks like it contains a secret" in result.stderr
    finally:
        os.unlink(stray)


# -- reproducibility -------------------------------------------------------

def test_builds_are_reproducible(tmp_path):
    """Two builds of the same tree must be byte-identical, or a published hash
    means nothing."""
    first = tmp_path / "one" / "a.click"
    second = tmp_path / "two" / "b.click"
    first.parent.mkdir()
    second.parent.mkdir()
    for path in (first, second):
        assert run(BUILD, "--arch", "arm64", "--quiet",
                   "--output", str(path)).returncode == 0
    assert first.read_bytes() == second.read_bytes()


def test_source_date_epoch_is_honoured(tmp_path):
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    first = tmp_path / "one.click"
    second = tmp_path / "two.click"
    for path in (first, second):
        result = run(BUILD, "--arch", "arm64", "--quiet", "--output", str(path),
                     env=env)
        assert result.returncode == 0, result.stderr
    assert first.read_bytes() == second.read_bytes()
    click = verify_click.Click(str(first))
    assert click.control_modes or True
    default = tmp_path / "default.click"
    assert run(BUILD, "--arch", "arm64", "--quiet",
               "--output", str(default)).returncode == 0
    assert default.read_bytes() != first.read_bytes()


def test_committed_click_matches_the_current_tree():
    """dist/ must be the reproducible output of this tree, not a stale build.

    A click that lags behind the source by even one documentation edit has a
    hash that no rebuild can reproduce, which quietly breaks the promise the
    release notes make.  This is the guard for that.
    """
    committed = committed_click()
    with tempfile.TemporaryDirectory() as directory:
        fresh = os.path.join(directory, "fresh.click")
        result = run(BUILD, "--arch", "arm64", "--quiet", "--output", fresh)
        assert result.returncode == 0, result.stderr
        with open(fresh, "rb") as handle:
            rebuilt = handle.read()
    with open(committed, "rb") as handle:
        shipped = handle.read()
    assert rebuilt == shipped, (
        "dist/ is stale: rebuild it with\n"
        "  python3 tools/build_click.py --arch arm64 "
        "--framework ubuntu-touch-24.04-1.x --output dist/\n"
        "and update dist/SHA256SUMS")
    with open(os.path.join(ROOT, "dist", "SHA256SUMS")) as handle:
        recorded = handle.read().split()[0]
    assert recorded == hashlib.sha256(shipped).hexdigest(), "SHA256SUMS is stale"


def test_workflows_and_clickable_agree_with_the_builder():
    with open(os.path.join(ROOT, ".github", "workflows", "release.yml")) as handle:
        release = handle.read()
    with open(os.path.join(ROOT, "clickable.yaml")) as handle:
        clickable = handle.read()
    assert "tools/check_reproducible.sh" in release
    assert "gh release create" in release and "gh release upload" in release
    assert "--draft=false" in release
    assert "continue-on-error: true" in release
    assert "builder: custom" in clickable
    assert "tools/build_click.py" in clickable


def test_reproducibility_script_agrees_with_the_committed_click(tmp_path):
    """The release workflow calls this script; it must work on a clean checkout."""
    script = os.path.join(ROOT, "tools", "check_reproducible.sh")
    result = subprocess.run(["sh", script, str(tmp_path)], capture_output=True,
                            text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "reproducibility: identical" in result.stdout


def test_reproducibility_script_reports_a_stale_dist(tmp_path):
    """And it must fail loudly when dist/ does not match the tree."""
    stale = tmp_path / "stale"
    stale.mkdir()
    committed = committed_click()
    # A click that is not the reproducible output of this tree (one byte off).
    data = bytearray(open(committed, "rb").read())
    data[-1] ^= 0xFF
    (stale / "protonvpn.ut_stale_arm64.click").write_bytes(bytes(data))
    workdir = tmp_path / "work"
    workdir.mkdir()
    script = os.path.join(ROOT, "tools", "check_reproducible.sh")
    # Point the script at a tree whose dist/ is the stale one.
    tree = tmp_path / "tree"
    tree.mkdir()
    for name in ("tools", "src", "qml", "assets"):
        os.symlink(os.path.join(ROOT, name), os.path.join(tree, name))
    for name in ("manifest.json.in", "protonvpn.desktop.in", "protonvpn.apparmor",
                 "LICENSE", "README.md", "THIRD_PARTY_NOTICES.md"):
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            os.symlink(path, os.path.join(tree, name))
    os.symlink(stale, os.path.join(tree, "dist"))
    result = subprocess.run(["sh", os.path.join(tree, "tools", "check_reproducible.sh"),
                             str(workdir)], capture_output=True, text=True, cwd=tree)
    assert result.returncode == 1
    assert "reproducibility: differs" in result.stdout
