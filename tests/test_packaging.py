"""The packaging tools, exercised end to end.

These run the real builder and the real verifier rather than mocking them: the
artefact that ships is the thing under test.  Both architectures are built, then
verified, and the verifier is also pointed at deliberately broken clicks to prove
it fails when it should.
"""

import json
import os
import subprocess
import sys
import tarfile
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "tools", "build_click.py")
VERIFY = os.path.join(ROOT, "tools", "verify_click.py")


def run(script, *args):
    return subprocess.run([sys.executable, script] + list(args),
                          capture_output=True, text=True, cwd=ROOT)


@pytest.fixture(scope="module")
def arm64_click():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "protonvpn.ut_1.0.0_arm64.click")
        result = run(BUILD, "--arch", "arm64",
                     "--framework", "ubuntu-touch-24.04-1.x", "--output", path)
        assert result.returncode == 0, result.stdout + result.stderr
        yield path


def test_arm64_click_builds_and_verifies(arm64_click):
    result = run(VERIFY, arm64_click, "--arch", "arm64",
                 "--framework", "ubuntu-touch-24.04-1.x")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "click looks installable" in result.stdout


def test_manifest_is_substituted(arm64_click):
    with tarfile.open(arm64_click) as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read())
    assert manifest["name"] == "protonvpn.ut"
    assert manifest["architecture"] == "arm64"
    assert manifest["framework"] == "ubuntu-touch-24.04-1.x"
    assert manifest["hooks"]["protonvpn"]["apparmor"] == "protonvpn.apparmor"
    assert "@CLICK" not in json.dumps(manifest)


def test_apparmor_policy_matches_the_framework(arm64_click):
    with tarfile.open(arm64_click) as tar:
        policy = json.loads(tar.extractfile("protonvpn.apparmor").read())
    assert policy["policy_version"] == "2404.1"
    assert policy["template"] == "unconfined"
    assert "networking" in policy["policy_groups"]


def test_only_the_arm64_userspace_binary_is_shipped(arm64_click):
    with tarfile.open(arm64_click) as tar:
        names = tar.getnames()
        binary = tar.extractfile("src/vendor/wireguard-go-arm64").read()
    assert "src/vendor/wireguard-go-amd64" not in names
    assert binary[:4] == b"\x7fELF"
    assert int.from_bytes(binary[18:20], "little") == 0xB7  # EM_AARCH64


def test_python_sources_and_qml_are_included_but_not_tests(arm64_click):
    with tarfile.open(arm64_click) as tar:
        names = set(tar.getnames())
    for needed in ("qml/Main.qml", "qml/pages/HomePage.qml", "src/backend.py",
                   "src/helper_root.py", "src/protonvpn/engine.py",
                   "src/protonvpn/pgp.py", "src/protonvpn/ed25519.py",
                   "assets/logo.svg", "assets/logo.png", "LICENSE"):
        assert needed in names, needed
    assert not [name for name in names if name.startswith("tests/")]
    assert not [name for name in names if name.endswith(".pyc")]
    assert not [name for name in names if "docs/" in name]


def test_amd64_build_picks_the_other_binary():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "amd64.click")
        assert run(BUILD, "--arch", "amd64", "--output", path).returncode == 0
        result = run(VERIFY, path, "--arch", "amd64")
        assert result.returncode == 0, result.stdout
        with tarfile.open(path) as tar:
            names = tar.getnames()
            binary = tar.extractfile("src/vendor/wireguard-go-amd64").read()
        assert "src/vendor/wireguard-go-arm64" not in names
        assert int.from_bytes(binary[18:20], "little") == 0x3E  # EM_X86_64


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


def test_clickable_yaml_delegates_to_the_same_builder():
    with open(os.path.join(ROOT, "clickable.yaml")) as handle:
        content = handle.read()
    assert "builder: custom" in content
    assert "tools/build_click.py" in content
    assert "ubuntu-touch-24.04-1.x" in content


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
    """SOURCE_DATE_EPOCH changes the stamped time but not between identical runs."""
    first = tmp_path / "one.click"
    second = tmp_path / "two.click"
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    for path in (first, second):
        result = subprocess.run(
            [sys.executable, BUILD, "--arch", "arm64", "--quiet",
             "--output", str(path)],
            capture_output=True, text=True, cwd=ROOT, env=env)
        assert result.returncode == 0, result.stderr
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(first) as tar:
        assert tar.getmember("manifest.json").mtime == 1700000000
    # ...and it really is a different artefact from the default-timestamp build.
    default = tmp_path / "default.click"
    assert run(BUILD, "--arch", "arm64", "--quiet",
               "--output", str(default)).returncode == 0
    assert default.read_bytes() != first.read_bytes()


def test_release_workflow_ships_the_committed_artefact():
    with open(os.path.join(ROOT, ".github", "workflows", "release.yml")) as handle:
        content = handle.read()
    # It must not rebuild-and-attach (that would publish hashes nobody can match)
    assert "cmp build/protonvpn.ut_1.0.0_arm64.click" in content
    assert "gh release create" in content and "gh release upload" in content
    # Publishing must survive a reproducibility mismatch, and must always end
    # with a published (not draft) release.
    assert "--draft=false" in content
    assert "continue-on-error: true" in content
    # The asset list is the committed click plus its checksum.
    assert "dist/protonvpn.ut_1.0.0_arm64.click dist/SHA256SUMS" in content


def test_committed_click_matches_the_current_tree():
    """dist/ must be the reproducible output of this tree, not a stale build.

    A click that lags behind the source by even one documentation edit has a
    hash that no rebuild can reproduce, which quietly breaks the promise the
    release notes make.  This is the guard for that.
    """
    committed = os.path.join(ROOT, "dist", "protonvpn.ut_1.0.0_arm64.click")
    assert os.path.exists(committed), (
        "dist/ has no click; build one with tools/build_click.py --arch arm64")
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
    import hashlib
    assert recorded == hashlib.sha256(shipped).hexdigest(), "SHA256SUMS is stale"
