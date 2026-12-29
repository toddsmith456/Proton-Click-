#!/usr/bin/env python3
"""Probe Proton's API for the things this app depends on, without an account.

Checks, in order, and prints a verdict for each:

1. which client identity Proton currently accepts (``x-pm-appversion`` gate),
2. that ``/auth/info`` answers and its signed modulus verifies against Proton's
   pinned key,
3. that the SRP handshake reaches the credential check (a deliberately wrong
   password must come back as ``8002``, not as a parsing or protocol error),
4. that the VPN endpoints this app uses are routed and gated as expected
   (``401`` for an unauthenticated request, not ``404`` / ``5003``).

No credentials are needed or stored.  Run it after a Proton release, or when the
app reports that the client version is no longer supported:

    python3 tools/live_probe.py
    python3 tools/live_probe.py --version 5.30.0.0
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

from protonvpn import PROTON_APP_VERSION, PROTON_APP_VERSION_FALLBACKS  # noqa: E402
from protonvpn.api import ProtonVPNClient  # noqa: E402
from protonvpn.pgp import PROTON_MODULUS_FINGERPRINT, SignatureInvalid  # noqa: E402
from protonvpn.srp import parse_modulus  # noqa: E402
from protonvpn.transport import (  # noqa: E402
    ApiError,
    InvalidCredentials,
    NetworkError,
    SessionExpired,
    Transport,
    VersionRejected,
)

PROBE_USER = "protonvpn-ut-probe-not-a-real-account"
ENDPOINTS = ("/vpn/v2", "/vpn/v2/clientconfig",
             "/vpn/v2/logicals?SecureCoreFilter=all&WithState=true")


class Prober:
    def __init__(self) -> None:
        self.failures = 0

    def ok(self, message: str) -> None:
        print("  ok    " + message)

    def warn(self, message: str) -> None:
        print("  warn  " + message)

    def fail(self, message: str) -> None:
        self.failures += 1
        print("  FAIL  " + message)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", default=None,
                        help="client version to probe (default: the built-in one)")
    parser.add_argument("--host", default=None)
    args = parser.parse_args(argv)

    report = Prober()
    version = args.version or PROTON_APP_VERSION
    transport = Transport(app_version=version,
                          hosts=[args.host] if args.host else None)

    print("identity gate")
    started = time.time()
    try:
        info = transport.request("/auth/info", method="POST",
                                 json_data={"Username": PROBE_USER},
                                 authenticated=False)
    except VersionRejected as exc:
        report.fail("%s is refused (%s)" % (version, exc))
        print("        tried fallbacks: %s" % ", ".join(PROTON_APP_VERSION_FALLBACKS))
        return 1
    except NetworkError as exc:
        report.fail("cannot reach Proton: %s" % exc)
        return 1
    except ApiError as exc:
        report.fail("unexpected answer to /auth/info: %s" % exc)
        return 1
    report.ok("%s accepted in %.2fs (host %s)"
              % (transport.appversion_header, time.time() - started,
                 transport._preferred_host))

    print("signed modulus")
    try:
        modulus = parse_modulus(info.get("Modulus", ""))
    except SignatureInvalid as exc:
        report.fail("modulus signature did not verify against %s: %s"
                    % (PROTON_MODULUS_FINGERPRINT, exc))
        return 1
    except Exception as exc:  # noqa: BLE001 - report anything unexpected
        report.fail("could not read the modulus: %s: %s" % (type(exc).__name__, exc))
        return 1
    raw = base64.b64decode(modulus)
    report.ok("signature verified against %s, %d-bit modulus"
              % (PROTON_MODULUS_FINGERPRINT[:16], int.from_bytes(raw, "big").bit_length()))

    print("login path")
    client = ProtonVPNClient(transport)
    try:
        client.login(PROBE_USER, "deliberately-wrong-password")
        report.fail("a bogus account was accepted - something is very wrong")
    except InvalidCredentials as exc:
        report.ok("reached the credential check and was refused (%s)" % exc)
    except ApiError as exc:
        report.fail("login path failed before the credential check: %s: %s"
                    % (type(exc).__name__, exc))

    print("vpn endpoints")
    for path in ENDPOINTS:
        try:
            transport.request(path)
            report.warn("%s answered without a token" % path)
        except SessionExpired:
            report.ok("%s is routed and gated (401)" % path)
        except VersionRejected as exc:
            report.fail("%s refuses this identity: %s" % (path, exc))
        except ApiError as exc:
            code = getattr(exc, "code", None)
            if code in (401, 403) or getattr(exc, "http_status", None) in (401, 403):
                report.ok("%s is routed and gated (%s)" % (path, code))
            else:
                report.fail("%s answered %s" % (path, exc))

    print()
    if report.failures:
        print("%d check(s) failed" % report.failures)
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
