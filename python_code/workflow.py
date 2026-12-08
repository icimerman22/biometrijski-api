import logging
from io import StringIO
from pathlib import Path

from .api import login, temporary_server
from .biometrics import FaceVerifier
from .evaluation import REPEAT_CASES, Measurement, collect, defense_check, write_measurements
from .security import BASELINE_API, VARIANTS, ProtectedVerifier, Reply
from .tls import create_local_tls


SINGLE_USE_PERSON = "s11"
SINGLE_USE_IMAGE = 4
SINGLE_USE_SAMPLE = f"{SINGLE_USE_PERSON}/{SINGLE_USE_IMAGE}.pgm"


def evaluate_gui(
    image_root: Path, results_path: Path, threshold: float | None,
) -> tuple[FaceVerifier, list[Measurement], str]:
    try:
        faces = FaceVerifier(image_root, threshold)
    except FileNotFoundError as error:
        raise ValueError(f"Nedostaje ORL fotografija: {error.filename}") from error
    rows = collect(faces)
    try:
        write_measurements(rows, results_path, faces.threshold)
    except PermissionError:
        message = (
            "Spremanje nije uspjelo. Zatvorite otvoreni CSV ili provjerite dopuštenja mape."
        )
        return faces, rows, message
    return faces, rows, ""


def verify_sample(
    faces: FaceVerifier, person: str, sample_person: str, image: int,
) -> tuple[Reply, ...]:
    features = faces.features(sample_person, image)
    tls = create_local_tls()
    service = ProtectedVerifier(faces)
    with temporary_server(service) as http_port, temporary_server(service, tls.server) as tls_port:
        return _verify_all(http_port, tls_port, tls, person, features)


def _verify_all(http_port, tls_port, tls, person, features):
    return tuple(
        login(variant, http_port if variant == BASELINE_API else tls_port, tls.client, person, features)
        for variant in VARIANTS
    )


def demonstrate_single_use(faces):
    logger = logging.Logger("biometric_api.demo", level=logging.INFO)
    tls = create_local_tls()
    features = faces.features(SINGLE_USE_PERSON, SINGLE_USE_IMAGE)
    service = ProtectedVerifier(faces)
    with temporary_server(service) as http_port, temporary_server(service, tls.server) as tls_port:
        first = _verify_all(http_port, tls_port, tls, SINGLE_USE_PERSON, features)
        fresh = _verify_all(http_port, tls_port, tls, SINGLE_USE_PERSON, features)
    with StringIO() as audit:
        logger.addHandler(logging.StreamHandler(audit))
        duplicates = {
            variant: defense_check(faces, variant, reason, SINGLE_USE_PERSON, features, logger=logger)
            for variant, reason in REPEAT_CASES.items()
        }
        events = tuple(audit.getvalue().splitlines())
    return first, duplicates, fresh, events


def verification_status(reply):
    if reply.status != 200:
        layer = f"HTTP {reply.status}" if reply.status is not None else "TLS"
        return f"{layer} · {reply.body['reason']}"
    return "Prihvaćeno" if reply.body["accepted"] else "Lice se ne podudara"
