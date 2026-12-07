"""Read-only executable fingerprints; an unstable file never supplies a digest."""
from pathlib import Path
import _ogk_rust

_ORIG_PATH_OPEN = Path.open


def file_identity(stat):
    return _ogk_rust.exec_file_identity(stat)


def hash_file(path, expected):
    return _ogk_rust.exec_hash_file(path, expected)

