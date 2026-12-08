from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile


@contextmanager
def atomic_text_writer(path, *, encoding="utf-8", newline=None):
    stream = NamedTemporaryFile(
        mode="w", encoding=encoding, newline=newline, dir=path.parent,
        prefix=f".{path.stem}-", suffix=".tmp", delete=False,
    )
    temporary = Path(stream.name)
    try:
        with stream:
            yield stream
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
