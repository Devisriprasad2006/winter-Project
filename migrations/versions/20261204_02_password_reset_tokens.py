"""Add password_reset_tokens table for self-service password resets."""
from alembic import op
from sqlalchemy import inspect

from backend.app.database import models as _models
from backend.app.database.connection import Base

revision = "20261204_02"
down_revision = "20261203_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    if "password_reset_tokens" not in inspector.get_table_names():
        _models.PasswordResetToken.__table__.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    if "password_reset_tokens" in inspector.get_table_names():
        op.drop_table("password_reset_tokens")
