"""Create application tables without disturbing existing schemas."""
from alembic import op
from sqlalchemy import Boolean, Column, String, inspect, text

from backend.app.database import models as _models
from backend.app.database.connection import Base

revision = "20261203_01"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)
    inspector = inspect(bind)

    if "scans" in inspector.get_table_names():
        columns = {column["name"] for column in inspector.get_columns("scans")}
        if "ai_status" not in columns:
            op.add_column(
                "scans",
                Column("ai_status", String(20), nullable=False, server_default="unavailable"),
            )

    if "recommendations" in inspector.get_table_names():
        columns = {column["name"] for column in inspector.get_columns("recommendations")}
        if "ai_generated" not in columns:
            op.add_column(
                "recommendations",
                Column("ai_generated", Boolean, nullable=False, server_default=text("false")),
            )


def downgrade() -> None:
    raise RuntimeError(
        "This compatibility migration may adopt tables that existed before Alembic. "
        "Automatic rollback is disabled to prevent deleting pre-existing application data; "
        "restore a backup or create a forward migration instead."
    )
