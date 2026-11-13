import os

from alembic import context

from server.app import agent_models, privacy_models, quota_models  # Register all persistent tables.
from server.app.db import make_engine
from server.app.models import Base

url = context.config.attributes.get("database_url") or os.getenv(
    "OGK_DATABASE_URL", "sqlite:///openguard.sqlite3",
)

if context.is_offline_mode():
    context.configure(url=url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            context.configure(connection=connection, target_metadata=Base.metadata,
                              render_as_batch=True, transactional_ddl=True)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
