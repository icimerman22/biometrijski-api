import json
import logging
import re
import secrets
from collections import deque
from dataclasses import dataclass
from threading import Lock
from time import monotonic, time

from .biometrics import FEATURE_COUNT, MAX_FEATURE

CHALLENGE_TTL = 30
TIMESTAMP_MAX_AGE = 30
TIMESTAMP_FUTURE_SKEW = 5
RATE_WINDOW = 10
RATE_LIMIT = 10
LOGGER = logging.getLogger("biometric_api")
HEX_NONCE = re.compile(r"[0-9a-f]{32}")
BASELINE_API = "API bez zaštite"
MTLS_API = "TLS + autentifikacija"
CHALLENGE_API = "Challenge–Response"
TIMESTAMP_API = "Nonce + vremenska oznaka"
VARIANTS = (BASELINE_API, MTLS_API, CHALLENGE_API, TIMESTAMP_API)
SHORT_VARIANTS = dict(zip(VARIANTS, ("Bez zaštite", "TLS + auth", "Challenge–Response", "Nonce + vrijeme"), strict=True))


def json_bytes(data):
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Reply:
    status: int | None
    body: dict


@dataclass
class Challenge:
    person: str
    client: str
    expires_at: float
    used: bool = False


class ChallengeStore:
    def __init__(self, clock):
        self._clock = clock
        self._entries = {}
        self._lock = Lock()

    def issue(self, person, client):
        with self._lock:
            now = self._clock()
            self._entries = {
                nonce: entry for nonce, entry in self._entries.items()
                if entry.expires_at + CHALLENGE_TTL > now
            }
            nonce = secrets.token_hex(16)
            self._entries[nonce] = Challenge(person, client, now + CHALLENGE_TTL)
            return nonce

    def consume(self, person, client, nonce):
        """Provjera i označavanje jednokratnog izazova pod istim zaključavanjem."""
        with self._lock:
            entry = self._entries.get(nonce)
            if entry is None or (entry.person, entry.client) != (person, client):
                return "unknown_challenge"
            if self._clock() >= entry.expires_at:
                return "expired_challenge"
            if entry.used:
                return "used_challenge"
            entry.used = True
            return "ok"


class TimestampStore:
    def __init__(self, clock):
        self._clock = clock
        self._server_time = float("-inf")
        self._entries = {}
        self._lock = Lock()

    def consume(self, client, nonce, timestamp):
        with self._lock:
            # Ne otvaraj prethodno zatvoren vremenski prozor ako se sat pomakne unatrag.
            now = self._server_time = max(self._server_time, int(self._clock()))
            if timestamp < now - TIMESTAMP_MAX_AGE:
                return "expired_timestamp"
            if timestamp > now + TIMESTAMP_FUTURE_SKEW:
                return "future_timestamp"
            self._entries = {
                key: expiry for key, expiry in self._entries.items() if expiry >= now
            }
            key = client, nonce
            if key in self._entries:
                return "used_nonce"
            self._entries[key] = timestamp + TIMESTAMP_MAX_AGE
            return "ok"


class RateLimiter:
    def __init__(self, clock):
        self._clock = clock
        self._requests = {}
        self._lock = Lock()

    def allow(self, route, peer):
        with self._lock:
            now = self._clock()
            requests = self._requests.setdefault((route, peer), deque())
            while requests and requests[0] <= now - RATE_WINDOW:
                requests.popleft()
            if len(requests) >= RATE_LIMIT:
                return False
            requests.append(now)
            return True


def reject(variant, route, status, reason, *, logger=LOGGER):
    logger.info("%s | %s %s %s", variant, route, status if status is not None else "TLS", reason)
    return Reply(status, {"accepted": False, "reason": reason})


def valid_features(features):
    return len(features) == FEATURE_COUNT and all(
        type(value) is int and 0 <= value <= MAX_FEATURE for value in features
    )


class ProtectedVerifier:
    def __init__(self, faces, clock=monotonic, *, wall_clock=time, logger=LOGGER):
        self.faces = faces
        self.challenges = ChallengeStore(clock)
        self.timestamps = TimestampStore(wall_clock)
        self.rate = RateLimiter(clock)
        self._logger = logger

    def _reject(self, variant, route, status, reason):
        return reject(variant, route, status, reason, logger=self._logger)

    def _knows_person(self, person):
        return isinstance(person, str) and person in self.faces.templates

    def match(self, data, client=None):
        variant = MTLS_API if client is not None else BASELINE_API
        route = "match"
        if client is not None and not self.rate.allow(route, client):
            return self._reject(variant, route, 429, "rate_limited")
        error = self._validate_match(variant, route, data)
        return error or self._match(variant, route, data["person"], data["features"])

    def issue(self, data, client):
        if not self.rate.allow("challenge", client):
            return self._reject(CHALLENGE_API, "challenge", 429, "rate_limited")
        if not isinstance(data, dict) or data.keys() != {"person"}:
            return self._reject(CHALLENGE_API, "challenge", 400, "invalid_request")
        person = data["person"]
        if not self._knows_person(person):
            return self._reject(CHALLENGE_API, "challenge", 400, "invalid_request")
        nonce = self.challenges.issue(person, client)
        self._logger.info("%s | challenge 200 issued", CHALLENGE_API)
        return Reply(200, {"nonce": nonce, "expires_in": CHALLENGE_TTL})

    def verify(self, data, client):
        variant, route = CHALLENGE_API, "verify"
        if not self.rate.allow(route, client):
            return self._reject(variant, route, 429, "rate_limited")
        error = self._validate_match(variant, route, data, "nonce")
        if error is not None:
            return error
        result = self.challenges.consume(data["person"], client, data["nonce"])
        if result != "ok":
            return self._reject(variant, route, CHALLENGE_ERRORS[result], result)
        return self._match(variant, route, data["person"], data["features"])

    def verify_timestamp(self, data, client):
        variant, route = TIMESTAMP_API, "verify-timestamp"
        if not self.rate.allow(route, client):
            return self._reject(variant, route, 429, "rate_limited")
        error = self._validate_match(variant, route, data, "nonce", "timestamp")
        if error is not None:
            return error
        if type(data["timestamp"]) is not int:
            return self._reject(variant, route, 400, "invalid_timestamp")
        result = self.timestamps.consume(client, data["nonce"], data["timestamp"])
        if result != "ok":
            return self._reject(variant, route, TIMESTAMP_ERRORS[result], result)
        return self._match(variant, route, data["person"], data["features"])

    def _validate_match(self, variant, route, data, *fields):
        if not isinstance(data, dict) or data.keys() != {"person", "features", *fields}:
            return self._reject(variant, route, 400, "invalid_request")
        if not self._knows_person(data["person"]) or not isinstance(data["features"], list):
            return self._reject(variant, route, 400, "invalid_request")
        if "nonce" in data and (not isinstance(data["nonce"], str) or not HEX_NONCE.fullmatch(data["nonce"])):
            return self._reject(variant, route, 400, "invalid_nonce")
        if not valid_features(data["features"]):
            return self._reject(variant, route, 400, "invalid_features")
        return None

    def _match(self, variant, route, person, features):
        try:
            match = self.faces.verify(person, features)
        except ValueError:
            return self._reject(variant, route, 400, "invalid_features")
        reason = "match" if match.accepted else "no_match"
        self._logger.info("%s | %s 200 %s", variant, route, reason)
        return Reply(200, {
            "accepted": match.accepted, "reason": reason, "distance": match.distance
        })


CHALLENGE_ERRORS = {"unknown_challenge": 403, "expired_challenge": 410, "used_challenge": 409}
TIMESTAMP_ERRORS = {"expired_timestamp": 410, "future_timestamp": 400, "used_nonce": 409}
