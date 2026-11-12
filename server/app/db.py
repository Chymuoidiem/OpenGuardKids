from contextlib import contextmanager
import time

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session


def make_engine(url):
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def configure(connection, _):
        cursor = connection.cursor()
        try:
            cursor.execute("PRAGMA busy_timeout=1500")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.fetchone()
            cursor.execute("PRAGMA secure_delete=ON")
        finally:
            cursor.close()

    return engine


@contextmanager
def transaction(engine):
    with Session(engine, expire_on_commit=False) as db:
        for attempt in range(3):
            try:
                db.execute(text("BEGIN IMMEDIATE"))
                break
            except OperationalError as exc:
                db.rollback()
                if attempt == 2 or ((getattr(exc.orig, "sqlite_errorcode", 0) or 0) & 0xff) not in (5, 6):
                    raise
                time.sleep(0.025 * (attempt + 1))
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
