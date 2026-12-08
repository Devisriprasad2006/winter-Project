"""Persist structured finding analysis for reports."""
from alembic import op
from sqlalchemy import JSON, Column, inspect


revision = "20261208_03"
down_revision = "20261204_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    if "recommendations" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("recommendations")}
    if "analysis_details" not in columns:
        op.add_column(
            "recommendations",
            Column("analysis_details", JSON(), nullable=True),
        )


def downgrade() -> None:
    raise RuntimeError(
        "Recommendation analysis contains report data. Automatic rollback is disabled; "
        "restore a backup or create a forward migration."
    )
