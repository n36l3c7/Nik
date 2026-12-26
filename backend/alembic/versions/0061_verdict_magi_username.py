"""the verdict of an incident in the side panel, the username in MAGI of an account

- ``users.magi_username``: the person's username in MAGI, when it differs (None: it does not).
- The verdict and its confidence are system fields (app/fields.py): their rows are added when the server starts,
  and their values live in ``incidents.fields``, so they need no column. The layouts of the incident types that are
  already stored name the fields of their side panel, so a panel that is still the one Nik ships gets the two new
  fields at its end. A panel somebody arranged is left as it is.

Idempotent: the column is added only where missing, and a layout that shows either field is not touched.

Downgrade removes the column and takes the two fields off the side panels that were given them.

Revision ID: 0061_verdict_magi_username
Revises: 0060_zip_password
Create Date: 2026-12-26
"""

from __future__ import annotations

import json

import sqlalchemy as sa

from alembic import op

revision = "0061_verdict_magi_username"
down_revision = "0060_zip_password"
branch_labels = None
depends_on = None

_TABLE, _COLUMN = "users", "magi_username"
# The side panel Nik shipped until now, and what it gains: written out here, as a migration does not follow the code.
_PANEL = ["status", "severity", "owner", "ticket", "occurred", "tlp"]
_ADDED = ["verdict", "verdict_confidence"]


def _tables(bind) -> set[str]:
    return set(sa.inspect(bind).get_table_names())


def _has_column(bind) -> bool:
    return _TABLE in _tables(bind) and _COLUMN in {c["name"] for c in sa.inspect(bind).get_columns(_TABLE)}


def _panels(bind, before: list[str], after: list[str]) -> None:
    """Give every side panel that lists exactly ``before`` the fields ``after``."""
    if "incident_types" not in _tables(bind):
        return
    for row in bind.execute(sa.text("SELECT id, layout FROM incident_types")).all():
        layout = json.loads(row.layout) if isinstance(row.layout, str) else row.layout
        sections = layout.get("sections") if isinstance(layout, dict) else None
        if not sections:
            continue
        placed = [name for section in sections for name in section.get("fields") or []]
        if after == before + _ADDED and set(_ADDED) & set(placed):
            continue
        panel = next((section for section in sections if section.get("key")), None)
        if panel is None or panel.get("fields") != before:
            continue
        panel["fields"] = after
        bind.execute(
            sa.text("UPDATE incident_types SET layout = :layout WHERE id = :id"),
            {"layout": json.dumps(layout), "id": row.id},
        )


def upgrade() -> None:
    bind = op.get_bind()
    if _TABLE in _tables(bind) and not _has_column(bind):
        op.add_column(_TABLE, sa.Column(_COLUMN, sa.String(200), nullable=True))
    _panels(bind, _PANEL, _PANEL + _ADDED)


def downgrade() -> None:
    bind = op.get_bind()
    _panels(bind, _PANEL + _ADDED, _PANEL)
    if _has_column(bind):
        with op.batch_alter_table(_TABLE) as batch:
            batch.drop_column(_COLUMN)
