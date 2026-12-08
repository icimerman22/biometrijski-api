from dataclasses import dataclass
from math import sqrt
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IMAGE_ROOT = ROOT / "datasets" / "att-orl" / "images"
WIDTH = 92
HEIGHT = 112
BLOCK = 4
FEATURE_COUNT = (WIDTH // BLOCK) * (HEIGHT // BLOCK)
MAX_FEATURE = 255 * BLOCK * BLOCK
HEADER = b"P5\n92 112\n255\n"
VALIDATION_PEOPLE = tuple(f"s{person}" for person in range(1, 11))
TEST_PEOPLE = tuple(f"s{person}" for person in range(11, 41))
ENROLLMENT_IMAGES = range(1, 4)
PROBE_IMAGES = range(4, 11)


def load_features(path):
    """Čita ORL PGM i vraća zbroj sivih tonova svakog bloka 4 × 4."""
    data = path.read_bytes()
    if not data.startswith(HEADER) or len(data) != len(HEADER) + WIDTH * HEIGHT:
        raise ValueError(f"Neispravna ORL fotografija {path}")

    pixels = data[len(HEADER):]
    return tuple(
        sum(
            sum(pixels[row * WIDTH + x:row * WIDTH + x + BLOCK])
            for row in range(y, y + BLOCK)
        )
        for y in range(0, HEIGHT, BLOCK)
        for x in range(0, WIDTH, BLOCK)
    )


def normalize(values):
    average = sum(values) / len(values)
    centered = [value - average for value in values]
    length = sqrt(sum(value * value for value in centered))
    if length == 0:
        raise ValueError("Uzorak mora sadržavati različite sive tonove.")
    return tuple(value / length for value in centered)


def distance(probe, template):
    similarity = sum(left * right for left, right in zip(probe, template))
    return max(0.0, min(2.0, 1.0 - similarity))


@dataclass(frozen=True)
class Match:
    accepted: bool
    distance: float


@dataclass(frozen=True)
class Trial:
    claimed_person: str
    sample_person: str
    image: int

    @property
    def genuine(self):
        return self.claimed_person == self.sample_person


def trials(people):
    next_people = people[1:] + people[:1]
    for person, next_person in zip(people, next_people):
        for image in PROBE_IMAGES:
            yield Trial(person, person, image)
            yield Trial(next_person, person, image)


def choose_threshold(samples, templates):
    genuine_distances = []
    impostor_distances = []
    for trial in trials(VALIDATION_PEOPLE):
        probe = normalize(samples[trial.sample_person, trial.image])
        score = distance(probe, templates[trial.claimed_person])
        group = genuine_distances if trial.genuine else impostor_distances
        group.append(score)

    def error(cutoff):
        frr = sum(score > cutoff for score in genuine_distances) / len(genuine_distances)
        far = sum(score <= cutoff for score in impostor_distances) / len(impostor_distances)
        return (frr + far) / 2, cutoff

    return min({-1.0, *genuine_distances, *impostor_distances}, key=error)


def validate_threshold(value):
    if type(value) not in (int, float) or not 0 <= value <= 2:
        raise ValueError("Prag mora biti broj između 0 i 2.")
    return float(value)


class FaceVerifier:
    """Zajednička biometrijska provjera za lokalnu kontrolu i zaštićeni API."""

    def __init__(self, image_root=IMAGE_ROOT, threshold=None):
        people = VALIDATION_PEOPLE + TEST_PEOPLE
        self.samples = {
            (person, image): load_features(image_root / person / f"{image}.pgm")
            for person in people
            for image in (*ENROLLMENT_IMAGES, *PROBE_IMAGES)
        }
        templates = {}
        for person in people:
            enrollment = [normalize(self.samples[person, image]) for image in ENROLLMENT_IMAGES]
            templates[person] = normalize(
                tuple(sum(column) / len(enrollment) for column in zip(*enrollment))
            )
        self.calibrated_threshold = choose_threshold(self.samples, templates)
        self.set_threshold(threshold)
        self.templates = {person: templates[person] for person in TEST_PEOPLE}

    def set_threshold(self, value):
        self.threshold = self.calibrated_threshold if value is None else validate_threshold(value)

    def features(self, person, image):
        return self.samples[person, image]

    def verify(self, person, features):
        score = distance(normalize(features), self.templates[person])
        return Match(score <= self.threshold, score)
