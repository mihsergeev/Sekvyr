"""Индекс журнала по месту записи

Revision ID: 0030
Revises: 0029
Create Date: 2026-12-23

История окружения и список давно не читанных ключей отбирают журнал по началу
target ("12:/db:PASSWORD"). Без индекса это полный проход: на двух миллионах
строк окружение, где давно ничего не происходило, открывалось пять секунд.

Обычный CREATE INDEX, не CONCURRENTLY: миграция идет до старта панели, писать в
журнал в это время некому, а построение вне транзакции при обрыве оставило бы
в базе негодный индекс.
"""
from alembic import op


revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_audit_log_target",
        "audit_log",
        ["target"],
        postgresql_ops={"target": "text_pattern_ops"},
    )


def downgrade() -> None:
    op.drop_index("ix_audit_log_target", table_name="audit_log")
