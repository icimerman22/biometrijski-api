import json

from .biometrics import validate_threshold
from .storage import atomic_text_writer


def load_threshold(path):
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(settings, dict):
        raise ValueError("Neispravan format postavki.")
    threshold = settings.get("threshold")
    return None if threshold is None else validate_threshold(threshold)


def save_threshold(path, threshold):
    value = None if threshold is None else validate_threshold(threshold)
    with atomic_text_writer(path) as stream:
        json.dump({"threshold": value}, stream, indent=2)
        stream.write("\n")
