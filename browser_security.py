"""Browser authentication and server-side authorization policy."""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LEGACY_ACTIONS = frozenset({"view", "station.read", "steer", "deploy"})
ACTIONS = LEGACY_ACTIONS | {"disconnect"}
BASIC_READ = ACTIONS & {"view", "station.read"}
TOKEN = re.compile(r"[A-Za-z0-9._:@-]{1,128}")
NONCE = re.compile(r"[A-Za-z0-9_-]{22,128}")
ENCODED = re.compile(r"[A-Za-z0-9_-]+")
BSSID = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}")
INTERFACE = re.compile(r"hostapd\.[A-Za-z0-9_.-]{1,32}")
ASSERTION = "X-RoamWatch-Assertion"
SIGNING_CONTEXT = b"roamwatch.browser.v1\0"
MAX_AGE = 30
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
IDENTITY_HEADERS = {"forwarded-user", "remote-user", "x-forwarded-user", "x-forwarded-email",
                    "x-auth-request-user", "x-auth-request-email", "x-remote-user"}


@dataclass(frozen=True)
class Principal:
    actor: str
    session: str
    profile: str
    expires: int = 0


def decode(value):
    if not ENCODED.fullmatch(value):
        raise ValueError("Invalid base64url")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value:
        raise ValueError("Noncanonical base64url")
    return decoded


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def https_origin(value):
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.path or parts.query or parts.fragment
            or parts.username is not None or parts.password is not None or parts.port == 0
            or parts.geturl() != value or not value.isascii() or any(char.isspace() for char in value)):
        raise ValueError("Browser origin must be an exact HTTPS origin")
    return value


class BrowserPolicy:
    def __init__(self, config=None):
        config = {} if config is None else config
        self.mode = config.get("mode", "basic-read")
        if self.mode not in {"basic-read", "legacy-actions", "proxy"}:
            raise ValueError("Unknown web authentication mode")
        self.origin = https_origin(config["origin"]) if "origin" in config else None
        self.session_secret = secrets.token_bytes(32)
        self.replay_lock = threading.Lock()
        self.seen = {}
        self.grants = {}
        self.reboot_grants = {}
        self.aps = {}
        self.radios = {}
        if self.mode == "basic-read":
            return
        if not self.origin:
            raise ValueError("Browser action modes require an HTTPS origin")
        if self.mode == "legacy-actions":
            return
        self.issuer = config["issuer"]
        self.audience = config["audience"]
        self.require_mfa = config.get("require_mfa", True)
        if (not all(isinstance(value, str) and 0 < len(value) <= 256
                    for value in (self.issuer, self.audience)) or type(self.require_mfa) is not bool):
            raise ValueError("Invalid proxy identity settings")
        self.peers = frozenset(ipaddress.ip_address(peer) for peer in config["proxy_peers"])
        if not self.peers or any(peer.is_unspecified for peer in self.peers):
            raise ValueError("Configure exact proxy peer addresses")
        self.keys = {kid: Ed25519PublicKey.from_public_bytes(decode(key)) for kid, key in config["keys"].items()}
        if not self.keys or not all(TOKEN.fullmatch(kid) for kid in self.keys):
            raise ValueError("Configure trusted assertion public keys")
        for ap, site in config["aps"].items():
            if str(ipaddress.IPv4Address(ap)) != ap or not TOKEN.fullmatch(site):
                raise ValueError("Invalid AP scope")
            self.aps[ap] = site
        for actor, entries in config.get("reboot_grants", {}).items():
            if not self.require_mfa or not TOKEN.fullmatch(actor) or not isinstance(entries, list):
                raise ValueError("Reboot grants require an exact proxy identity and MFA")
            targets = set()
            for entry in entries:
                if (not isinstance(entry, dict) or set(entry) != {"ap", "site"}
                        or not isinstance(entry["ap"], str) or entry["ap"] not in self.aps
                        or self.aps[entry["ap"]] != entry["site"] or entry["ap"] in targets):
                    raise ValueError("Reboot grants require an exact AP and its enrolled site")
                targets.add(entry["ap"])
            self.reboot_grants[actor] = targets
        bssids = set()
        for node, radio in config.get("radios", {}).items():
            ap, _, interface = node.partition("#")
            if (ap not in self.aps or not INTERFACE.fullmatch(interface) or set(radio) != {"bssid", "ess", "ssid"}
                    or not BSSID.fullmatch(radio["bssid"]) or radio["bssid"] in bssids
                    or not TOKEN.fullmatch(radio["ess"]) or not 1 <= len(radio["ssid"].encode()) <= 32):
                raise ValueError("Invalid browser radio enrollment")
            bssids.add(radio["bssid"])
            self.radios[node] = {"site": self.aps[ap], "ess": radio["ess"], "ssid": radio["ssid"],
                                 "node": node, "bssid": radio["bssid"]}
        for actor, grants in config["grants"].items():
            if not TOKEN.fullmatch(actor) or not isinstance(grants, list):
                raise ValueError("Invalid browser subject or grants")
            self.grants[actor] = []
            for grant in grants:
                if set(grant) != {"action", "site", "ess"} or grant["action"] not in ACTIONS:
                    raise ValueError("Invalid permission")
                site, ess = grant["site"], grant["ess"]
                if (site != "*" and not TOKEN.fullmatch(site)) or (ess != "*" and not TOKEN.fullmatch(ess)):
                    raise ValueError("Invalid grant scope")
                self.grants[actor].append((grant["action"], site, ess))

    @classmethod
    def load(cls, path):
        try:
            config = json.loads(Path(path).read_bytes(), object_pairs_hook=unique_object)
        except FileNotFoundError:
            if path != "/config/web-access.json":
                raise
            config = {}
        return cls(config)

    def verify(self, headers, peer, method, target, credentials):
        if any(name.lower() in IDENTITY_HEADERS for name in headers):
            return None, None
        assertions = headers.get_all(ASSERTION, [])
        if self.mode == "proxy":
            if len(assertions) != 1 or headers.get_all("Authorization"):
                return None, None
            try:
                return self.verify_proxy(assertions[0], peer, method, target)
            except (InvalidSignature, ValueError, UnicodeError, RecursionError, KeyError, TypeError):
                return None, None
        if assertions or len(headers.get_all("Authorization", [])) != 1:
            return None, None
        try:
            scheme, encoded = headers["Authorization"].split(" ", 1)
            if scheme.lower() == "basic" and hmac.compare_digest(base64.b64decode(encoded, validate=True), credentials):
                return Principal("shared-basic", "shared-basic", self.mode), None
        except (ValueError, binascii.Error):
            pass
        return None, None

    def verify_proxy(self, assertion, peer, method, target):
        if ipaddress.ip_address(peer) not in self.peers or len(assertion) > 4096:
            raise ValueError("Invalid assertion peer")
        kid, payload, signature = assertion.split(".")
        self.keys[kid].verify(decode(signature), SIGNING_CONTEXT + f"{kid}.{payload}".encode("ascii"))
        claims = json.loads(decode(payload), object_pairs_hook=unique_object)
        if set(claims) != {"iss", "aud", "sub", "sid", "jti", "iat", "exp", "session_exp",
                          "mfa", "method", "target", "sha256", "origin"}:
            raise ValueError("Invalid assertion claims")
        now = int(time.time())
        iat, exp, session_exp = claims["iat"], claims["exp"], claims["session_exp"]
        if (not all(type(value) is int for value in (iat, exp, session_exp))
                or not now - MAX_AGE <= iat <= now + 2 or not now < exp <= min(iat + MAX_AGE, session_exp)
                or not now < session_exp <= now + 86400
                or claims["iss"] != self.issuer or claims["aud"] != self.audience or claims["origin"] != self.origin
                or claims["method"] != method or claims["target"] != target
                or not TOKEN.fullmatch(claims["sub"]) or not NONCE.fullmatch(claims["sid"])
                or not NONCE.fullmatch(claims["jti"]) or not re.fullmatch(r"[a-f0-9]{64}", claims["sha256"])
                or type(claims["mfa"]) is not bool or (self.require_mfa and not claims["mfa"])
                or (method == "GET" and claims["sha256"] != EMPTY_DIGEST)):
            raise ValueError("Invalid or expired assertion")
        with self.replay_lock:
            self.seen = {nonce: until for nonce, until in self.seen.items() if until > now}
            if claims["jti"] in self.seen or len(self.seen) >= 16384:
                raise ValueError("Repeated assertion or replay cache full")
            self.seen[claims["jti"]] = exp
        return Principal(claims["sub"], claims["sid"], "proxy", session_exp), (claims["sha256"], claims["jti"])

    def allowed(self, principal, action, site=None, ess=None, *, write=False):
        if principal.profile != self.mode or action not in ACTIONS:
            return False
        if principal.profile == "basic-read":
            return not write and action in BASIC_READ
        if principal.profile == "legacy-actions":
            return action in LEGACY_ACTIONS
        return any(grant_action == action and (grant_site == "*" or grant_site == site)
                   and (grant_ess == "*" or grant_ess == ess)
                   for grant_action, grant_site, grant_ess in self.grants.get(principal.actor, ()))

    def csrf(self, principal):
        return hmac.digest(self.session_secret, f"{principal.actor}\0{principal.session}".encode(), "sha256").hex()

    def station_scope(self, snapshot, node):
        if self.mode != "proxy":
            return {"site": None, "ess": None, "node": node}
        expected = self.radios.get(node)
        radio = snapshot.get("remote_info", {}).get(node)
        if expected is not None and isinstance(radio, dict) and isinstance(radio.get("bssid"), str):
            if radio.get("ssid") == expected["ssid"] and radio["bssid"].lower() == expected["bssid"]:
                return expected
        return None

    def deploy_scope(self, ap):
        if self.mode == "proxy" and ap not in self.aps:
            return None
        return {"site": self.aps.get(ap), "ess": None, "ap": ap}

    def reboot_scope(self, principal, ap):
        if self.mode == principal.profile == "proxy" and ap in self.reboot_grants.get(principal.actor, ()):
            return {"ap": ap, "site": self.aps[ap]}
        return None

    def allows_scope(self, principal, action, scope, *, write=False):
        return scope is not None and self.allowed(principal, action, scope["site"], scope["ess"], write=write)
