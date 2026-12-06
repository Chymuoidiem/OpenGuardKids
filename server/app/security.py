import _ogk_rust
from argon2 import PasswordHasher


passwords = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
COOKIE = "__Host-ogk_session"
CSRF_COOKIE = "__Host-ogk_csrf"
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def new_id():
    return _ogk_rust.new_id()


def token():
    return _ogk_rust.token()


def encode(raw):
    return _ogk_rust.encode(raw)


def digest(raw):
    return _ogk_rust.digest(raw)


def secret_hash(secret):
    return _ogk_rust.secret_hash(secret)


def keyed_hash(key, purpose, value):
    return _ogk_rust.keyed_hash(key, purpose, value)


def encrypt(key, purpose, value):
    return _ogk_rust.encrypt(key, purpose, value)


def decrypt(key, purpose, value):
    return _ogk_rust.decrypt(key, purpose, value)


def password_ok(encoded, candidate):
    return _ogk_rust.password_ok(passwords, encoded, candidate)
