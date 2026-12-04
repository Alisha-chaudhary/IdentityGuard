"""Additive migration: add the `issuer` column to `external_identities`.

IdentityGuard uses SQLite with SQLAlchemy `create_all()` (no Alembic).
`create_all()` creates missing tables but does NOT add columns to existing
tables. Run this script once against an existing database to add the
`issuer` column used to distinguish federated identity providers (OIDC
issuer / SAML IdP entity ID).

Usage:
    IDENTITYGUARD_DATABASE_URL=sqlite:///./identityguard.db \
        python -m scripts.migrate_federated_identity

Safe to re-run: the column is only added if it does not already exist.
No data is modified or deleted.
"""

from __future__ import annotations

from sqlalchemy import text

from app.db.session import engine


def column_exists(conn, table: str, column: str) -> bool:
    result = conn.execute(
        text(
            "SELECT 1 FROM pragma_table_info(:table) WHERE name = :column"
        ),
        {"table": table, "column": column},
    )
    return result.first() is not None


def migrate() -> None:
    with engine.connect() as conn:
        if not column_exists(conn, "external_identities", "issuer"):
            conn.execute(
                text(
                    "ALTER TABLE external_identities "
                    "ADD COLUMN issuer VARCHAR(255)"
                )
            )
            conn.commit()
            print("Added `issuer` column to external_identities.")
        else:
            print("`issuer` column already exists; no changes made.")


if __name__ == "__main__":
    migrate()
