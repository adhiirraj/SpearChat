"""Select PostgreSQL for deployment and SQLite for local development."""

import os

if os.environ.get("DATABASE_URL"):
    from db_postgres import *  # noqa: F401,F403
else:
    from db_sqlite import *  # noqa: F401,F403
