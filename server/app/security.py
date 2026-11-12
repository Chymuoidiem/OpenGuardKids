import base64
import hashlib
import hmac
import os
import secrets
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


passwords = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
COOKIE = "__Host-ogk_session"
CSRF_COOKIE = "__Host-ogk_csrf"
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def new_id():
    return str(uuid.uuid4())


def token():
    return secrets.token_urlsafe(32)


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def secret_hash(secret):
    return digest(secret.encode("utf-8"))


def keyed_hash(key, purpose, value):
    return hmac.digest(key, f"OGK:{purpose}:v1\0{value}".encode(), "sha256").hex()


def encrypt(key, purpose, value):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, value, purpose.encode())


def decrypt(key, purpose, value):
    return AESGCM(key).decrypt(value[:12], value[12:], purpose.encode())


def password_ok(encoded, candidate):
    try:
        return passwords.verify(encoded, candidate)
    except VerifyMismatchError:
        return False
