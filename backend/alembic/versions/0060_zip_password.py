"""the password of an encrypted collection

Release 7.1. A collection of host evidence (a triage zip) can be encrypted with a password that is not the usual
``infected``. The password a person gives is kept with the collection, so that the files chosen later can be taken
out of the zip without asking again:

- ``evidence_sources.zip_password``: the password, encrypted with the key of the server like every other secret
  (None: none was given). It goes with the row when the collection is deleted, and no answer of the API holds it.

Idempotent: the column is created only where missing.

Downgrade removes it.

Revision ID: 0060_zip_password
Revises: 0059_processes
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0060_zip_password"
down_revision = "0059_processes"
branch_labels = None
depends_on = None

_TABLE, _COLUMN = "evidence_sources", "zip_password"


def _has_column(bind) -> bool:
    inspector = sa.inspect(bind)
    if _TABLE not in set(inspector.get_table_names()):
        return False
    return _COLUMN in {column["name"] for column in inspector.get_columns(_TABLE)}


def upgrade() -> None:
    bind = op.get_bind()
    if _TABLE in set(sa.inspect(bind).get_table_names()) and not _has_column(bind):
        op.add_column(_TABLE, sa.Column(_COLUMN, sa.Text, nullable=True))


def downgrade() -> None:
    if _has_column(op.get_bind()):
        with op.batch_alter_table(_TABLE) as batch:
            batch.drop_column(_COLUMN)
