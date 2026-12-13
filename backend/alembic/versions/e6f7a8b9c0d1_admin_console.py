"""admin console: sessions, settings, password history, roles, machine groups, two-factor

Revision ID: e6f7a8b9c0d1
Revises: d0e1f2a3b4c5
Create Date: 2026-12-13

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e6f7a8b9c0d1"
down_revision: Union[str, None] = "d0e1f2a3b4c5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _tables() -> set:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _has_column(table: str, column: str) -> bool:
    return column in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    tz = sa.DateTime(timezone=True)
    if not _has_column("users", "password_changed_at"):
        op.add_column("users", sa.Column("password_changed_at", tz, nullable=True))
    if not _has_column("users", "totp_secret"):
        op.add_column("users", sa.Column("totp_secret", sa.String(64), nullable=True))
    if not _has_column("users", "totp_enabled"):
        op.add_column("users", sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))

    if not _has_column("users", "totp_last_step"):
        op.add_column("users", sa.Column("totp_last_step", sa.Integer(), nullable=True))
    if not _has_column("users", "totp_recovery"):
        op.add_column("users", sa.Column("totp_recovery", sa.JSON(), nullable=True))

    have = _tables()
    if "user_sessions" not in have:
        op.create_table(
            "user_sessions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("created_at", tz, nullable=False),
            sa.Column("last_seen", tz, nullable=False),
            sa.Column("expires_at", tz, nullable=False),
            sa.Column("ip_address", sa.String(50), nullable=True),
            sa.Column("user_agent", sa.String(255), nullable=True),
            sa.Column("revoked_at", tz, nullable=True),
            sa.Column("revoked_by", sa.String(255), nullable=True),
        )
        op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    if "system_settings" not in have:
        op.create_table(
            "system_settings",
            sa.Column("key", sa.String(100), primary_key=True),
            sa.Column("value", sa.JSON(), nullable=True),
            sa.Column("updated_at", tz, nullable=True),
            sa.Column("updated_by", sa.String(255), nullable=True),
        )
    if "password_history" not in have:
        op.create_table(
            "password_history",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("hashed_password", sa.String(255), nullable=False),
            sa.Column("created_at", tz, nullable=False),
        )
        op.create_index("ix_password_history_id", "password_history", ["id"])
        op.create_index("ix_password_history_user_id", "password_history", ["user_id"])
    if "role_definitions" not in have:
        op.create_table(
            "role_definitions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(50), nullable=False),
            sa.Column("description", sa.String(255), nullable=True),
            sa.Column("permissions", sa.JSON(), nullable=False),
            sa.Column("widgets", sa.JSON(), nullable=True),
            sa.Column("created_at", tz, nullable=False),
            sa.Column("created_by", sa.String(255), nullable=True),
        )
        op.create_index("ix_role_definitions_id", "role_definitions", ["id"])
        op.create_index("ix_role_definitions_name", "role_definitions", ["name"], unique=True)
    if "machine_groups" not in have:
        op.create_table(
            "machine_groups",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(100), nullable=False),
            sa.Column("description", sa.String(255), nullable=True),
            sa.Column("created_at", tz, nullable=False),
        )
        op.create_index("ix_machine_groups_id", "machine_groups", ["id"])
        op.create_index("ix_machine_groups_name", "machine_groups", ["name"], unique=True)
    if "machine_group_members" not in have:
        op.create_table(
            "machine_group_members",
            sa.Column("group_id", sa.Integer(), sa.ForeignKey("machine_groups.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("machine_id", sa.Integer(), sa.ForeignKey("machines.id", ondelete="CASCADE"), primary_key=True),
        )
    if "group_access" not in have:
        op.create_table(
            "group_access",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("group_id", sa.Integer(), sa.ForeignKey("machine_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("subject_type", sa.String(10), nullable=False),
            sa.Column("subject", sa.String(255), nullable=False),
            sa.Column("can_wake", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("can_kill", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("can_remove", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.UniqueConstraint("group_id", "subject_type", "subject", name="uq_group_access"),
        )
        op.create_index("ix_group_access_id", "group_access", ["id"])
        op.create_index("ix_group_access_group_id", "group_access", ["group_id"])


def downgrade() -> None:
    for t in ("group_access", "machine_group_members", "machine_groups", "role_definitions",
              "password_history", "system_settings", "user_sessions"):
        op.drop_table(t)
    for c in ("totp_recovery", "totp_last_step", "totp_enabled", "totp_secret", "password_changed_at"):
        op.drop_column("users", c)
