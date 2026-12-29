"""Transactional data migration from local SQLite databases to PostgreSQL.

Copies Custos inventory (`custos.db`) and isolated RBAC (`custos-rbac.db`)
databases in foreign-key dependency order using SQLAlchemy Core inserts,
preserving UUIDs, encrypted secrets/policies, UTC timestamps, audit logs,
and exact syslog outbox state without triggering duplicate ORM hooks.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from sqlalchemy import DateTime, func, select

from custos.database import Base, create_db_engine
from custos.rbac import RbacBase


def normalize_url(value):
    if "://" in value:
        return value
    return "sqlite:///" + str(Path(value).resolve())


def _normalize_row(table, row_mapping):
    data = dict(row_mapping)
    for column in table.columns:
        val = data.get(column.name)
        if isinstance(column.type, DateTime) and isinstance(val, datetime) and val.tzinfo is None:
            data[column.name] = val.replace(tzinfo=timezone.utc)
    return data


def migrate_metadata(source_url, target_url, metadata, *, init_schema=False, dry_run=False, batch_size=500):
    source = create_db_engine(normalize_url(source_url))
    target = create_db_engine(normalize_url(target_url))
    try:
        if init_schema and not dry_run:
            metadata.create_all(target)
        summary = {}
        with source.connect() as src_conn:
            if dry_run:
                for table in metadata.sorted_tables:
                    src_count = src_conn.execute(select(func.count()).select_from(table)).scalar_one()
                    summary[table.name] = {"source_rows": src_count, "copied_rows": 0}
                return summary
            with target.begin() as dst_conn:
                for table in metadata.sorted_tables:
                    existing = dst_conn.execute(select(func.count()).select_from(table)).scalar_one()
                    if existing > 0:
                        raise RuntimeError(
                            f"Target table '{table.name}' already contains {existing} rows; "
                            "refusing to overwrite a non-empty database."
                        )
                for table in metadata.sorted_tables:
                    src_count = src_conn.execute(select(func.count()).select_from(table)).scalar_one()
                    copied = 0
                    if src_count > 0:
                        result = src_conn.execute(select(table))
                        while True:
                            chunk = result.mappings().fetchmany(batch_size)
                            if not chunk:
                                break
                            rows = [_normalize_row(table, row) for row in chunk]
                            dst_conn.execute(table.insert(), rows)
                            copied += len(rows)
                    dst_count = dst_conn.execute(select(func.count()).select_from(table)).scalar_one()
                    if dst_count != src_count:
                        raise RuntimeError(
                            f"Row count mismatch on '{table.name}': source={src_count}, target={dst_count}"
                        )
                    summary[table.name] = {"source_rows": src_count, "copied_rows": copied}
        return summary
    finally:
        source.dispose()
        target.dispose()


def main():
    parser = argparse.ArgumentParser(description="Migrate Custos SQLite database(s) to PostgreSQL")
    parser.add_argument("--source-inventory", required=True, help="Source SQLite path or SQLAlchemy URL (custos.db)")
    parser.add_argument("--target-inventory", required=True, help="Target PostgreSQL URL (custos_inventory)")
    parser.add_argument("--source-rbac", help="Optional source RBAC SQLite path or URL (custos-rbac.db)")
    parser.add_argument("--target-rbac", help="Optional target RBAC PostgreSQL URL (custos_rbac)")
    parser.add_argument("--init-schema", action="store_true", help="Create missing tables/indexes on target before copying")
    parser.add_argument("--dry-run", action="store_true", help="Report source row counts without writing to target")
    parser.add_argument("--batch-size", type=int, default=500, help="Insert batch size (default: 500)")
    args = parser.parse_args()
    if bool(args.source_rbac) != bool(args.target_rbac):
        parser.error("Provide both --source-rbac and --target-rbac together, or omit both")
    report = {
        "dry_run": args.dry_run,
        "inventory": migrate_metadata(
            args.source_inventory,
            args.target_inventory,
            Base.metadata,
            init_schema=args.init_schema,
            dry_run=args.dry_run,
            batch_size=args.batch_size,
        ),
    }
    if args.source_rbac and args.target_rbac:
        report["rbac"] = migrate_metadata(
            args.source_rbac,
            args.target_rbac,
            RbacBase.metadata,
            init_schema=args.init_schema,
            dry_run=args.dry_run,
            batch_size=args.batch_size,
        )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
