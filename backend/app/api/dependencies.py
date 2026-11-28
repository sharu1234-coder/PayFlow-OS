"""Request dependencies for the merchant application.

`get_db` resolves the session factory when a request arrives, not
when this module is imported. Importing this module therefore
does not build a connection pool and does not read
`DATABASE_URL`, which is what lets the webhook verifier process
import the webhook route without acquiring the merchant
application's database identity.
"""

from collections.abc import Iterator

from sqlalchemy.orm import Session

from app.core.database import get_sessionmaker


def get_db() -> Iterator[Session]:
    with get_sessionmaker()() as session:
        yield session
