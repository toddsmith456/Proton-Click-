#!/usr/bin/env python3
"""Check the SRP implementation against Proton's live API, in one command.

The unit tests prove this client agrees with an independent implementation of
Proton's SRP variant. Only a real account can prove that the *variant itself* is
right, which is what this script does: it performs the actual login exchange and
stops before anything is stored. Nothing is written to disk, and the password is
read with getpass and never printed.

Usage:

    python3 tools/live_login_check.py you@proton.me [--version 4.22.0]

Exit codes: 0 = login succeeded, 2 = credentials/2FA/version problem with a
clear message, 3 = network problem.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

from protonvpn import PROTON_APP_VERSION, PROTON_API_HOSTS  # noqa: E402
from protonvpn.api import ProtonVPNClient  # noqa: E402
from protonvpn.transport import (  # noqa: E402
    ApiError,
    HumanVerificationRequired,
    InvalidCredentials,
    NetworkError,
    RateLimited,
    TwoFactorRequired,
    Transport,
    VersionRejected,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("username")
    parser.add_argument("--version", default=PROTON_APP_VERSION,
                        help="client version to report (default %(default)s)")
    parser.add_argument("--host", default=None, help="API host to use")
    parser.add_argument("--json", action="store_true", help="machine readable output")
    args = parser.parse_args(argv)

    password = getpass.getpass("Proton password (not stored): ")
    if not password:
        print("no password given", file=sys.stderr)
        return 2

    transport = Transport(hosts=[args.host] if args.host else PROTON_API_HOSTS,
                          app_version=args.version)
    client = ProtonVPNClient(transport)

    result = {"stage": "login", "appversion": transport.appversion_header,
              "hosts": transport.hosts}
    two_factor = None
    try:
        session = client.login(args.username, password)
    except TwoFactorRequired as exc:
        code = getpass.getpass("Two-factor code: ")
        try:
            session = client.login(args.username, "", code,
                                   uid=exc.uid, access_token=exc.access_token)
            two_factor = "totp"
        except ApiError as inner:
            result.update(ok=False, stage="2fa", error=str(inner),
                          code=getattr(inner, "code", None))
            print(json.dumps(result, indent=2) if args.json else
                  "two-factor failed: %s" % inner, file=sys.stderr)
            return 2
    except InvalidCredentials as exc:
        result.update(ok=False, stage="login", error=str(exc), code=exc.code)
        print(json.dumps(result, indent=2) if args.json else
              "credentials rejected: %s" % exc, file=sys.stderr)
        return 2
    except VersionRejected as exc:
        result.update(ok=False, stage="version-gate", error=str(exc), code=exc.code,
                      hint="try --version with the version of a current Proton "
                           "app, e.g. --version 4.22.0")
        print(json.dumps(result, indent=2) if args.json else
              "Proton retires client versions; this one was refused:\n  %s\n"
              "Retry with --version <current version>." % exc, file=sys.stderr)
        return 2
    except RateLimited as exc:
        result.update(ok=False, stage="rate-limit", error=str(exc))
        print(json.dumps(result, indent=2) if args.json else
              "rate limited by Proton: %s" % exc, file=sys.stderr)
        return 3
    except HumanVerificationRequired as exc:
        result.update(ok=False, stage="human-verification", error=str(exc))
        print(json.dumps(result, indent=2) if args.json else
              "Proton wants an interactive verification for this account/network:\n"
              "  %s\nComplete it once in a browser on the same network, then retry."
              % exc, file=sys.stderr)
        return 2
    except NetworkError as exc:
        result.update(ok=False, stage="network", error=str(exc))
        print(json.dumps(result, indent=2) if args.json else
              "network problem: %s" % exc, file=sys.stderr)
        return 3
    except ApiError as exc:
        result.update(ok=False, stage="api", error=str(exc),
                      code=getattr(exc, "code", None))
        print(json.dumps(result, indent=2) if args.json else
              "API error: %s" % exc, file=sys.stderr)
        return 2

    result.update(ok=True, uid_prefix=session.uid[:8] + "…",
                  scopes=session.scopes, two_factor=two_factor)

    # Optional: prove the server list and key registration also work.
    try:
        servers = client.logicals()
        result["logical_servers"] = len(servers)
        vpn = client.vpn_info().get("VPN", {})
        result["max_tier"] = vpn.get("MaxTier")
        result["max_connect"] = vpn.get("MaxConnect")
    except ApiError as exc:
        result["server_list_error"] = str(exc)

    try:
        from protonvpn.x25519 import keypair
        private_key, public_key = keypair()
        certificate = client.register_wireguard_key(public_key)
        ipv4, dns = client.wireguard_addresses(certificate)
        result["wireguard"] = {"registered": True, "address": ipv4, "dns": dns,
                               "certificate_keys": sorted(certificate.keys())[:12]}
    except ApiError as exc:
        result["wireguard"] = {"registered": False, "error": str(exc)}

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("login OK")
        print("  identity   : %s" % transport.appversion_header)
        print("  host       : %s" % transport._preferred_host)
        print("  uid        : %s" % result["uid_prefix"])
        print("  scopes     : %s" % ", ".join(session.scopes or []) or "-")
        if "logical_servers" in result:
            print("  servers    : %d (max tier %s, max connections %s)"
                  % (result["logical_servers"], result.get("max_tier"),
                     result.get("max_connect")))
        else:
            print("  servers    : could not list (%s)"
                  % result.get("server_list_error"))
        wg = result.get("wireguard", {})
        print("  wireguard  : %s" % ("registered, address %s, dns %s"
                                     % (wg.get("address"), wg.get("dns"))
                                     if wg.get("registered")
                                     else "not registered (%s)" % wg.get("error")))
        print("\nNothing was stored. The session token above was discarded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
