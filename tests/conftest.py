from dataclasses import dataclass
from pathlib import Path
import secrets

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest

from server.app.config import Settings
from server.app.main import create_app
from server.app.security import CSRF_COOKIE, digest


ORIGIN = "https://testserver"
API = "/api/v1"
PASSWORD = "test-suite only passphrase"
ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Clock:
    value: int = 1_800_000_000

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def migration_config(url):
    config = Config(ROOT / "alembic.ini")
    config.attributes["database_url"] = url
    return config


@pytest.fixture
def config(tmp_path):
    return Settings(f"sqlite:///{(tmp_path / 'test.sqlite3').as_posix()}",
                    secrets.token_bytes(32), ORIGIN, allow_registration=True)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(config, clock):
    command.upgrade(migration_config(config.database_url), "head")
    return create_app(config, clock=clock)


@pytest.fixture
def client(app):
    with TestClient(app, base_url=ORIGIN) as result:
        yield result


def mutation(client, method, path, body=None, *, headers=None):
    selected = {"Origin": ORIGIN, "X-CSRF-Token": client.cookies.get(CSRF_COOKIE, "")}
    options = {"headers": selected | (headers or {})}
    if body is not None:
        options["json"] = body
    return client.request(method, API + path, **options)


def expect(response, status):
    assert response.status_code == status, response.text
    return response.json() if response.content else None


def login(client, name, password=PASSWORD, **options):
    expect(client.get(API + "/auth/csrf"), 200)
    return mutation(client, "POST", "/auth/login", {"login": name, "password": password, **options})


def parent(client, name="parent.one"):
    expect(client.get(API + "/auth/csrf"), 200)
    expect(mutation(client, "POST", "/auth/register", {"login": name, "password": PASSWORD}), 201)
    return expect(login(client, name), 200)


def child(client, nickname="Bé Mây", **options):
    return expect(mutation(client, "POST", "/children", {"nickname": nickname, **options}), 201)


def create_code(client, child_id):
    return expect(mutation(client, "POST", "/enroll/create",
                           {"child_id": child_id, "consent_version": "privacy-v1"}), 201)["code"]


def enrollment_body(code):
    proof = secrets.token_bytes(32)
    return {"code": code, "device_proof": proof.hex(), "installation_id_hash": digest(proof)}


def enroll(client, child_id):
    code = create_code(client, child_id)
    return expect(client.post(API + "/enroll/complete", json=enrollment_body(code)), 201)


def bearer(tokens):
    return {"Authorization": "Bearer " + tokens["access_token"]}
