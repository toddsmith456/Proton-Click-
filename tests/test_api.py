"""Transport error mapping and the login/logout/refresh flows.

A fake HTTP layer stands in for Proton: every case here is a response the real
API is documented (or known) to produce, including the ones that used to be
silently swallowed by other clients.
"""

import base64
import io
import json
import os
import urllib.error

import pytest

from protonvpn import api, transport
from protonvpn.transport import Transport

MODULUS = base64.b64encode(bytes.fromhex(
    "1B64DF29DEDD8656245DB7EEE751442AD9CF1DAFC5A71A94076385C2FBF9FA7AD63E94CB365EC94E"
    "BA5BE131CF63D3930CAC4755DE6D0625C24DD9A906551D216601222EBA94FF50C78B8B26DBF27636"
    "F4019F1700BA091287462CFFAD4F88B22D66BBF8993090865E46D077EC1FDB78CB2AB0D036AD786B"
    "046B5D93BD473C95779914CB93F607FD7EFB9D34161951263CE794BF181FB301EE444D170999EAFF"
    "9427CC4151BD91A755F1A184009C1418B16EEC7BFC2D5F88D42B38A4CC176B73EAB132FE37DD7E1"
    "162DCA1D13E81A6F10F090DE77EB8CC492CD0B19BB6FC151F5B4AD56B14308D582D86471390C4223"
    "400AEE3D5E94C973FB997D59F8A9F309F")).decode()


class FakeResponse(io.BytesIO):
    def __init__(self, payload, status=200):
        super().__init__(json.dumps(payload).encode())
        self.status = status

    def read(self, *args):
        return super().read(*args)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Replays a scripted sequence of responses and records the requests."""

    def __init__(self, responses=None):
        self.responses = [self._normalise(r) for r in (responses or [])]
        self.requests = []

    @staticmethod
    def _normalise(entry):
        if isinstance(entry, tuple):
            return entry
        return (entry, 200)

    def add(self, payload, status=200):
        self.responses.append((payload, status))

    def open(self, request, timeout=None):
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("unexpected request to %s" % request.full_url)
        payload, status = self.responses.pop(0)
        if status >= 400:
            body = io.BytesIO(json.dumps(payload).encode())
            raise urllib.error.HTTPError(request.full_url, status,
                                        payload.get("Error", "error"),
                                        request.headers, body)
        return FakeResponse(payload, status)


def make_client(responses=None, fallbacks=None):
    opener = FakeOpener(responses)
    tr = Transport(hosts=["https://vpn-api.proton.me"], opener=opener,
                   app_fallbacks=fallbacks if fallbacks is not None else [])
    return api.ProtonVPNClient(tr), opener


FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return handle.read()


def make_login_responses(signed_modulus, auth_payload=None):
    """The two answers /auth/info and /auth give on a successful sign-in."""
    return [
        ({"Code": 1000, "Modulus": signed_modulus,
          "ServerEphemeral": base64.b64encode(bytes(range(256))).decode(),
          "Salt": base64.b64encode(b"0123456789").decode(),
          "SRPSession": "session-abc", "Version": 4}, 200),
        (auth_payload or {}, 200),
    ]


# -- login path -----------------------------------------------------------

def test_login_uses_the_signed_modulus_from_proton():
    """The captured live answer must carry a login through to /auth."""
    client, opener = make_client(make_login_responses(
        fixture("signed_modulus.txt"), {"Code": 8002, "Error": "nope"}))
    with pytest.raises(transport.InvalidCredentials):
        client.login("someone@proton.me", "wrong-password")
    auth_request = opener.requests[-1]
    payload = json.loads(auth_request.data.decode())
    assert set(payload) == {"Username", "ClientEphemeral", "ClientProof", "SRPSession"}
    assert payload["SRPSession"] == "session-abc"
    # The ephemeral key is a full 256-byte little-endian integer, as Proton expects.
    assert len(base64.b64decode(payload["ClientEphemeral"])) == 256
    # And so is the proof, because PMHash produces 256 bytes.
    assert len(base64.b64decode(payload["ClientProof"])) == 256


def test_login_refuses_a_modulus_whose_signature_is_broken():
    """A tampered modulus must stop sign-in before any proof is computed."""
    tampered = fixture("signed_modulus.txt").replace("U9FCAwsj", "U9FCAwsk")
    client, opener = make_client(make_login_responses(tampered))
    with pytest.raises(transport.ApiError) as excinfo:
        client.login("someone@proton.me", "password")
    message = str(excinfo.value)
    assert "modulus" in message.lower()
    assert "refusing" in message.lower() or "did not verify" in message.lower()
    # Only /auth/info was called: the password-protecting step never ran.
    assert len(opener.requests) == 1


# -- transport ------------------------------------------------------------

def test_headers_identify_the_client():
    client, opener = make_client([({"Code": 1000}, 200)])
    client.transport.request("/vpn/v2")
    request = opener.requests[0]
    assert request.get_header("X-pm-appversion") == "linux-vpn-gui@5.30.0.0"
    assert request.get_header("X-pm-apiversion") == "4"
    assert "ProtonVPN/5.30.0.0" in request.get_header("User-agent")
    assert request.get_header("Accept") == "application/vnd.protonmail.v1+json"


def test_identity_is_negotiated_when_the_version_is_retired():
    """Proton answers 5003 for retired versions; the transport walks its
    fallback list and remembers what worked, without bothering the user."""
    client, opener = make_client([({"Code": 5003, "Error": "no longer supported"}, 422),
                                 ({"Code": 1000, "VPN": {}}, 200)],
                                fallbacks=["linux-vpn-gui@5.2.0.0",
                                           "windows-vpn@4.22.0+deb12"])
    assert client.transport.request("/vpn/v2") == {"Code": 1000, "VPN": {}}
    assert client.transport.app_version == "linux-vpn-gui@5.2.0.0"
    assert client.transport.accepted_version == "linux-vpn-gui@5.2.0.0"
    headers = [r.get_header("X-pm-appversion") for r in opener.requests]
    assert headers == ["linux-vpn-gui@5.30.0.0", "linux-vpn-gui@5.2.0.0"]
    # A second call goes straight to the identity that worked.
    opener.add({"Code": 1000})
    client.transport.request("/vpn/v2")
    assert opener.requests[-1].get_header("X-pm-appversion") == "linux-vpn-gui@5.2.0.0"


def test_negotiation_gives_up_after_the_last_candidate():
    client, opener = make_client([({"Code": 5003, "Error": "no"}, 422),
                                 ({"Code": 5003, "Error": "no"}, 422)],
                                fallbacks=["linux-vpn-gui@5.2.0.0"])
    with pytest.raises(transport.VersionRejected):
        client.transport.request("/vpn/v2")
    assert len(opener.requests) == 2
    assert client.transport.app_version == "linux-vpn-gui@5.2.0.0"


def test_negotiation_is_off_when_the_user_sets_a_version():
    """An explicit version in Settings is used verbatim, with no guessing."""
    client, opener = make_client([({"Code": 5003, "Error": "no"}, 422)],
                                fallbacks=[])
    client.transport.app_version = "linux-vpn-gui@9.9.9"
    with pytest.raises(transport.VersionRejected):
        client.transport.request("/vpn/v2")
    assert len(opener.requests) == 1
    assert opener.requests[0].get_header("X-pm-appversion") == "linux-vpn-gui@9.9.9"


def test_full_header_override_reaches_the_wire_unchanged():
    client, opener = make_client([({"Code": 1000}, 200)])
    client.transport.app_version = "windows-vpn@4.22.0+deb12"
    client.transport.request("/vpn/v2")
    assert opener.requests[0].get_header("X-pm-appversion") == "windows-vpn@4.22.0+deb12"
    assert "ProtonVPN/4.22.0+deb12" in opener.requests[0].get_header("User-agent")


def test_authenticated_headers_are_added():
    client, opener = make_client([({"Code": 1000}, 200)])
    client.transport.set_session("uid-1", "token-1", "refresh-1")
    client.transport.request("/vpn/v2")
    request = opener.requests[0]
    assert request.get_header("X-pm-uid") == "uid-1"
    assert request.get_header("Authorization") == "Bearer token-1"


def test_error_codes_are_mapped():
    cases = [
        (8002, "InvalidCredentials"),
        (8003, "TwoFactorRequired"),
        (9001, "HumanVerificationRequired"),
        (5003, "VersionRejected"),
        (5002, "VersionRejected"),
        (401, "SessionExpired"),
    ]
    for code, expected in cases:
        client, _ = make_client([({"Code": code, "Error": "nope"}, 400)])
        with pytest.raises(getattr(transport, expected)):
            client.transport.request("/vpn/v2")
        del client


def test_rate_limit_carries_retry_after():
    client, _ = make_client([({"Code": 429, "Error": "slow down"}, 429)])
    with pytest.raises(transport.RateLimited) as info:
        client.transport.request("/vpn/v2")
    assert info.value.retry_after is None or isinstance(info.value.retry_after, str)


def test_server_error_falls_back_to_next_host():
    opener = FakeOpener([({"Code": 5000, "Error": "boom"}, 502),
                         ({"Code": 1000, "VPN": {"MaxTier": 2}}, 200)])
    tr = Transport(hosts=["https://a.example", "https://b.example"], opener=opener)
    client = api.ProtonVPNClient(tr)
    assert client.vpn_info()["VPN"]["MaxTier"] == 2
    assert "b.example" in opener.requests[1].full_url


def test_network_failure_on_every_host_raises_network_error():
    class Boom:
        def open(self, request, timeout=None):
            raise urllib.error.URLError("no route to host")

    tr = Transport(hosts=["https://a.example"], opener=Boom())
    with pytest.raises(transport.NetworkError):
        tr.request("/vpn/v2")


def test_successful_host_is_remembered():
    opener = FakeOpener([({"Code": 1000}, 200), ({"Code": 1000}, 200)])
    tr = Transport(hosts=["https://a.example", "https://b.example"], opener=opener)
    tr.request("/vpn/v2")
    tr.request("/vpn/v2")
    assert "a.example" in opener.requests[1].full_url


def test_version_header_can_be_overridden():
    tr = Transport(app_version="4.99.0")
    assert tr.appversion_header == "linux-vpn-gui@4.99.0"


# -- login ----------------------------------------------------------------

def auth_info():
    return {"Code": 1001, "Modulus": MODULUS,
            "ServerEphemeral": base64.b64encode(b"\x05" * 256).decode(),
            "Salt": base64.b64encode(b"s" * 16).decode(),
            "Version": 4, "SRPSession": "srp-session-1"}


def login_success():
    return {"Code": 1000, "UID": "uid-123", "AccessToken": "access-123",
            "RefreshToken": "refresh-123", "Scopes": ["vpn", "full"],
            "ServerProof": base64.b64encode(b"p" * 256).decode()}


def test_login_requires_server_proof():
    client, _ = make_client([auth_info(), {"Code": 1000, "UID": "uid"}])
    with pytest.raises(Exception) as info:
        client.login("user@proton.me", "password")
    assert "server proof" in str(info.value).lower() or "ServerProof" in str(info.value)


def test_login_sends_srp_payload():
    client, opener = make_client([auth_info(), login_success()])
    with pytest.raises(Exception):
        # The fake server proof will not match, but the request is what we check.
        client.login("user@proton.me", "password")
    body = json.loads(opener.requests[1].data)
    assert body["Username"] == "user@proton.me"
    assert body["SRPSession"] == "srp-session-1"
    assert base64.b64decode(body["ClientEphemeral"])
    assert base64.b64decode(body["ClientProof"])


def test_login_with_wrong_password_raises_invalid_credentials():
    client, _ = make_client([auth_info(), {"Code": 8002, "Error": "bad creds"}])
    with pytest.raises(transport.InvalidCredentials):
        client.login("user@proton.me", "nope")


def test_two_factor_challenge_is_surfaced_with_uid():
    client, _ = make_client([
        auth_info(),
        ({"Code": 8003, "Error": "2FA needed",
          "Details": {"UID": "uid-2fa", "AccessToken": "tmp-token"}}, 400),
    ])
    with pytest.raises(transport.TwoFactorRequired) as info:
        client.login("user@proton.me", "password")
    assert info.value.uid == "uid-2fa"
    assert info.value.access_token == "tmp-token"


def test_two_factor_completion_stores_session():
    client, opener = make_client([
        {"Code": 1000, "UID": "uid-2fa", "AccessToken": "access-2fa",
         "RefreshToken": "refresh-2fa", "Scopes": ["full"]},
    ])
    session = client.login("user@proton.me", "", two_factor_code="123456",
                           uid="uid-2fa", access_token="tmp-token")
    assert session.uid == "uid-2fa"
    assert opener.requests[0].full_url.endswith("/auth/2fa")
    assert json.loads(opener.requests[0].data) == {"TwoFactorCode": "123456"}
    assert opener.requests[0].get_header("X-pm-uid") == "uid-2fa"


def test_login_requires_username_and_password():
    client, _ = make_client()
    with pytest.raises(ValueError):
        client.login("", "password")
    with pytest.raises(ValueError):
        client.login("user", "")


def test_refresh_updates_tokens():
    client, opener = make_client([
        {"Code": 1000, "AccessToken": "new-access", "RefreshToken": "new-refresh",
         "Scopes": ["vpn"]},
    ])
    client.session = api.Session("uid", "old", "old-refresh", ["vpn"])
    client.transport.set_session("uid", "old", "old-refresh")
    session = client.refresh()
    assert session.access_token == "new-access"
    assert session.refresh_token == "new-refresh"
    body = json.loads(opener.requests[0].data)
    assert body["GrantType"] == "refresh_token"
    assert body["RefreshToken"] == "old-refresh"


def test_refresh_without_token_is_session_expired():
    client, _ = make_client([{"Code": 401, "Error": "Invalid access token"}])
    client.session = api.Session("uid", "old", "bad-refresh")
    with pytest.raises(transport.SessionExpired):
        client.refresh()


def test_session_roundtrip_never_leaks_tokens_in_repr():
    session = api.Session("uid-123456", "access", "refresh")
    assert "access" not in repr(session)
    assert api.Session.from_dict(session.as_dict()).uid == "uid-123456"


# -- server list ----------------------------------------------------------

def test_logicals_prefers_v2_and_falls_back():
    client, opener = make_client([
        ({"Code": 404, "Error": "Path not found"}, 404),
        ({"Code": 1000, "LogicalServers": [{"Name": "CH#1"}]}, 200),
    ])
    servers = client.logicals()
    assert servers[0]["Name"] == "CH#1"
    assert "v2/logicals" in opener.requests[0].full_url
    assert "v1/logicals" in opener.requests[1].full_url


def test_logicals_passes_secure_core_filter():
    client, opener = make_client([{"Code": 1000, "LogicalServers": []}])
    client.logicals(secure_core=True)
    assert "SecureCoreFilter=all" in opener.requests[0].full_url


# -- WireGuard certificate ------------------------------------------------

def test_register_key_tries_persistent_mode_first():
    client, opener = make_client([{"Code": 1000, "IPv4": "10.2.0.2"}])
    result = client.register_wireguard_key("pubkey+b64=")
    assert result["IPv4"] == "10.2.0.2"
    body = json.loads(opener.requests[0].data)
    assert body["ClientPublicKey"] == "pubkey+b64="
    assert body["Mode"] == "persistent"


def test_register_key_retries_without_mode():
    client, opener = make_client([
        ({"Code": 4000, "Error": "unknown field"}, 400),
        {"Code": 1000, "Device": {"IPv4Address": "10.2.0.7", "DNS": ["10.2.0.9"]}},
    ])
    result = client.register_wireguard_key("pubkey+b64=")
    assert "Mode" not in json.loads(opener.requests[1].data)
    assert client.wireguard_addresses(result) == ("10.2.0.7", "10.2.0.9")


def test_wireguard_addresses_falls_back_to_proton_defaults():
    assert api.ProtonVPNClient.wireguard_addresses({}) == ("10.2.0.2", "10.2.0.1")
    assert api.ProtonVPNClient.wireguard_addresses(None) == ("10.2.0.2", "10.2.0.1")


def test_wireguard_addresses_accepts_prefixed_ipv4():
    assert api.ProtonVPNClient.wireguard_addresses({"IPv4": "10.2.0.5/32"})[0] == \
        "10.2.0.5"
