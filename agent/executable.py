"""Read-only executable fingerprints; an unstable file never supplies a digest."""
import _ogk_rust


def file_identity(stat):
    return _ogk_rust.exec_file_identity(stat)


def hash_file(path, expected):
    return _ogk_rust.exec_hash_file(path, expected)

