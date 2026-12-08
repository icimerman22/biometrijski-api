import csv
from dataclasses import asdict, dataclass, fields
from itertools import batched
from math import ceil
from queue import Queue
from statistics import mean, median
from time import perf_counter

from .api import check_client_auth, login, temporary_server
from .biometrics import ROOT, TEST_PEOPLE, trials
from .security import (
    BASELINE_API, CHALLENGE_API, CHALLENGE_ERRORS, CHALLENGE_TTL, MTLS_API, RATE_LIMIT,
    TIMESTAMP_API, TIMESTAMP_ERRORS, TIMESTAMP_FUTURE_SKEW, TIMESTAMP_MAX_AGE, VARIANTS,
    LOGGER, ProtectedVerifier,
)
from .storage import atomic_text_writer
from .tls import create_local_tls


RESULTS = ROOT / "code_docs" / "results"
REPEAT_CASES = {CHALLENGE_API: "used_challenge", TIMESTAMP_API: "used_nonce"}
DEFENSE_CASES = {
    (MTLS_API, "client_certificate_required"): (None, "Nedostaje klijentski certifikat"),
    (MTLS_API, "rate_limited"): (429, "Ograničenje učestalosti"),
    (CHALLENGE_API, "unknown_challenge"): (CHALLENGE_ERRORS["unknown_challenge"], "Nepoznat izazov"),
    (CHALLENGE_API, "expired_challenge"): (CHALLENGE_ERRORS["expired_challenge"], "Istekao izazov"),
    (CHALLENGE_API, "used_challenge"): (CHALLENGE_ERRORS["used_challenge"], "Iskorišten izazov"),
    (CHALLENGE_API, "invalid_nonce"): (400, "Neispravan nonce"),
    (CHALLENGE_API, "rate_limited"): (429, "Ograničenje učestalosti"),
    (TIMESTAMP_API, "expired_timestamp"): (TIMESTAMP_ERRORS["expired_timestamp"], "Prestara vremenska oznaka"),
    (TIMESTAMP_API, "future_timestamp"): (TIMESTAMP_ERRORS["future_timestamp"], "Vrijeme predaleko u budućnosti"),
    (TIMESTAMP_API, "used_nonce"): (TIMESTAMP_ERRORS["used_nonce"], "Iskorišten nonce"),
    (TIMESTAMP_API, "invalid_nonce"): (400, "Neispravan nonce"),
    (TIMESTAMP_API, "invalid_timestamp"): (400, "Neispravna vremenska oznaka"),
    (TIMESTAMP_API, "rate_limited"): (429, "Ograničenje učestalosti"),
}
FIXTURE_CLIENT = "authenticated-test-client"
FIXTURE_TIME = 1_800_000_000


def defense_check(faces, variant, reason, person, features, *, logger=LOGGER):
    """Provjerava odluku servisa u unaprijed zadanom obrambenom stanju."""
    now = 0
    service = ProtectedVerifier(faces, clock=lambda: now, wall_clock=lambda: FIXTURE_TIME, logger=logger)
    data = {"person": person, "features": list(features)}
    if reason == "rate_limited":
        route, verify = {
            MTLS_API: ("match", service.match),
            CHALLENGE_API: ("verify", service.verify),
            TIMESTAMP_API: ("verify-timestamp", service.verify_timestamp),
        }[variant]
        for _ in range(RATE_LIMIT):
            service.rate.allow(route, FIXTURE_CLIENT)
        if variant != MTLS_API:
            data["nonce"] = "0" * 32
        if variant == TIMESTAMP_API:
            data["timestamp"] = FIXTURE_TIME
        return verify(data, FIXTURE_CLIENT)

    data["nonce"] = "invalid" if reason == "invalid_nonce" else "0" * 32
    if variant == CHALLENGE_API:
        if reason in {"expired_challenge", "used_challenge"}:
            data["nonce"] = service.challenges.issue(person, FIXTURE_CLIENT)
        if reason == "used_challenge":
            service.challenges.consume(person, FIXTURE_CLIENT, data["nonce"])
        if reason == "expired_challenge":
            now += CHALLENGE_TTL
        return service.verify(data, FIXTURE_CLIENT)

    data["timestamp"] = {
        "expired_timestamp": FIXTURE_TIME - TIMESTAMP_MAX_AGE - 1,
        "future_timestamp": FIXTURE_TIME + TIMESTAMP_FUTURE_SKEW + 1,
        "invalid_timestamp": "invalid",
    }.get(reason, FIXTURE_TIME)
    if reason == "used_nonce":
        service.timestamps.consume(FIXTURE_CLIENT, data["nonce"], data["timestamp"])
    return service.verify_timestamp(data, FIXTURE_CLIENT)


@dataclass(frozen=True)
class Measurement:
    group: str
    variant: str
    claimed_person: str
    sample_person: str
    image: int
    accepted: bool
    reason: str
    elapsed_ms: float | None = None
    distance: float | None = None
    status: int | None = None
    expected_reason: str = ""


def elapsed_ms(started):
    return (perf_counter() - started) * 1000


def collect(faces):
    """Izvodi biometrijsku usporedbu i obrambene provjere za četiri varijante."""
    tls = create_local_tls()
    return [
        *measure_biometrics(faces, tls),
        *measure_defenses(faces, tls),
    ]


def measure_biometrics(faces, tls):
    for batch_number, batch in enumerate(batched(trials(TEST_PEOPLE), RATE_LIMIT)):
        # Svaka serija stane u ograničenje učestalosti, neovisno o brzini mjerenja.
        service = ProtectedVerifier(faces)
        with temporary_server(service) as http_port, temporary_server(service, tls.server) as tls_port:
            for index, trial in enumerate(batch):
                features = faces.features(trial.sample_person, trial.image)
                group = "genuine" if trial.genuine else "impostor"
                offset = (batch_number * RATE_LIMIT + index) % len(VARIANTS)
                for variant in VARIANTS[offset:] + VARIANTS[:offset]:
                    port = http_port if variant == BASELINE_API else tls_port
                    started = perf_counter()
                    reply = login(variant, port, tls.client, trial.claimed_person, features)
                    duration = elapsed_ms(started)
                    if reply.status != 200:
                        raise ValueError(f"{variant}: HTTP {reply.status} ({reply.body['reason']})")
                    yield Measurement(
                        group, variant, trial.claimed_person, trial.sample_person, trial.image,
                        reply.body["accepted"], reply.body["reason"], duration,
                        reply.body["distance"], reply.status,
                    )


def measure_defenses(faces, tls):
    handshake_failures = Queue()
    with temporary_server(ProtectedVerifier(faces), tls.server, handshake_failures=handshake_failures) as port:
        for person in TEST_PEOPLE:
            features = faces.features(person, 4)
            for variant, expected in DEFENSE_CASES:
                if expected == "client_certificate_required":
                    reply = check_client_auth(port, tls.client_without_certificate, handshake_failures)
                else:
                    reply = defense_check(faces, variant, expected, person, features)
                yield Measurement(
                    "defense", variant, person, person, 4, reply.body["accepted"],
                    reply.body["reason"], status=reply.status, expected_reason=expected,
                )


def latency(rows):
    values = sorted(row.elapsed_ms for row in rows)
    return mean(values), median(values), values[ceil(0.95 * len(values)) - 1]


@dataclass(frozen=True)
class VariantMetrics:
    genuine: int
    accepted: int
    impostor: int
    false_accepts: int
    times: tuple[float, float, float]

    @property
    def gar(self):
        return 100 * self.accepted / self.genuine

    @property
    def far(self):
        return 100 * self.false_accepts / self.impostor

    @property
    def frr(self):
        return 100 * (self.genuine - self.accepted) / self.genuine


def variant_metrics(rows, variant):
    genuine = [row for row in rows if row.variant == variant and row.group == "genuine"]
    impostor = [row for row in rows if row.variant == variant and row.group == "impostor"]
    return VariantMetrics(
        len(genuine), sum(row.accepted for row in genuine),
        len(impostor), sum(row.accepted for row in impostor), latency(genuine + impostor),
    )


def defense_counts(rows, variant, reason):
    subset = [
        row for row in rows if row.group == "defense" and (row.variant, row.expected_reason) == (variant, reason)
    ]
    rejected = sum(matches_defense_expectation(row) for row in subset)
    return rejected, len(subset)


def matches_defense_expectation(row):
    status, _ = DEFENSE_CASES[row.variant, row.expected_reason]
    return not row.accepted and row.status == status and row.reason == row.expected_reason


def representative_biometric_errors(rows, threshold):
    """Odabire pogreške najbliže pragu iz osnovne varijante."""
    candidates = [row for row in rows if row.variant == BASELINE_API and row.distance is not None]
    return tuple(
        min(
            (row for row in candidates if row.group == group and row.accepted == accepted),
            key=lambda row: abs(row.distance - threshold),
            default=None,
        )
        for group, accepted in (("genuine", False), ("impostor", True))
    )


@dataclass(frozen=True)
class EvaluationSummary:
    variants: dict[str, VariantMetrics]
    defenses: dict[tuple[str, str], tuple[int, int]]


def summarize(rows):
    """Izračunava biometrijske metrike i sažima obrambene provjere."""
    return EvaluationSummary(
        variants={name: variant_metrics(rows, name) for name in VARIANTS},
        defenses={case: defense_counts(rows, *case) for case in DEFENSE_CASES},
    )


def write_measurements(rows, path, threshold):
    """Zamjenjuje CSV tek nakon što je novi zapis dovršen."""
    names = [field.name for field in fields(Measurement)] + ["threshold"]
    with atomic_text_writer(path, encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=names)
        writer.writeheader()
        writer.writerows(dict(asdict(row), threshold=threshold) for row in rows)
