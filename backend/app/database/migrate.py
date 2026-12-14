"""
Minimal schema upgrade for databases created by an older version.

`Base.metadata.create_all` creates missing tables but never adds columns to
existing ones. This adds any model column missing from its table, provided
the column is nullable (so existing rows stay valid). It never drops,
renames or changes columns; anything beyond adding columns needs a real
migration tool.
"""

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeMeta


def add_missing_columns(engine: Engine, base: DeclarativeMeta) -> list[str]:
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    added = []
    with engine.begin() as conn:
        for table in base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue  # create_all handles new tables
            present = {c["name"] for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in present:
                    continue
                if not column.nullable:
                    raise RuntimeError(
                        f"Cannot add NOT NULL column {table.name}.{column.name} automatically; "
                        "migrate this database manually or recreate it."
                    )
                col_type = column.type.compile(dialect=engine.dialect)
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {col_type}'))
                added.append(f"{table.name}.{column.name}")
    return added
