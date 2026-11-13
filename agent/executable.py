"""Read-only executable fingerprints; an unstable file never supplies a digest."""
import hashlib
import os


def file_identity(stat):
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)


def hash_file(path, expected):
    with path.open("rb") as stream:
        if file_identity(os.fstat(stream.fileno())) != expected:
            return None
        value = hashlib.file_digest(stream, "sha256").hexdigest()
        if file_identity(os.fstat(stream.fileno())) != expected:
            return None
    return value if file_identity(path.stat()) == expected else None

