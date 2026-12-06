import _ogk_rust
from sqlalchemy import create_engine, event


def make_engine(url):
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def configure(connection, record):
        _ogk_rust.db_configure(connection, record)

    return engine


def transaction(engine):
    return _ogk_rust.TransactionCtx(engine)
