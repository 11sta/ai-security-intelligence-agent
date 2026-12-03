"""A-only metadata base; import never configures an engine or opens a database.

C shared.Base and its four-table contract are deliberately not used here.
"""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass
