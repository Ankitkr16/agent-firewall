"""Add authorization, DLP, provenance taint, sequence analysis, hash-bound HITL, and ablation tables.

Revision ID: 0002_advanced
Revises:
Create Date: 2026-12-05
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_advanced"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "provenance_records" not in existing_tables:
        op.create_table(
            "provenance_records",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("session_id", sa.String(100), nullable=False),
            sa.Column("action_record_id", sa.String(36), sa.ForeignKey("action_records.id", ondelete="SET NULL"), nullable=True),
            sa.Column("source_type", sa.String(64), nullable=False),
            sa.Column("source_identifier", sa.String(255), nullable=False, server_default=""),
            sa.Column("trust_classification", sa.String(32), nullable=False),
            sa.Column("is_tainted", sa.Boolean, nullable=False, server_default=sa.false()),
            sa.Column("taint_propagated_to", sa.JSON, nullable=False),
            sa.Column("content_hash", sa.String(128), nullable=False, server_default=""),
            sa.Column("content_excerpt", sa.Text, nullable=False, server_default=""),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "ablation_experiments" not in existing_tables:
        op.create_table(
            "ablation_experiments",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("triggered_by_id", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("dataset_scope", sa.String(80), nullable=False, server_default="combined"),
            sa.Column("modes_json", sa.JSON, nullable=False),
            sa.Column("layer_contribution_json", sa.JSON, nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    op.drop_table("ablation_experiments")
    op.drop_table("provenance_records")
