"""Elevated local parent authorization over the agent's pinned HTTPS transport."""
import _ogk_rust

from .storage import Store
from .transport import HTTPError, Transport


def authorize():
    return _ogk_rust.uninst_authorize()
