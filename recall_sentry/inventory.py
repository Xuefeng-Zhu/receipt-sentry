"""SQLite household inventory store (`household/inventory.db`).

Deduplicates purchased products by `(retailer, order_id, sku)` (falling back to
model/ASIN/UPC/product slug when SKU is absent) and tracks ingested receipt SHA-256s
and household vehicles.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from recall_sentry.extract import ExtractedItem, VehicleRecord


def _norm_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")


def compute_dedupe_sku(item: ExtractedItem) -> str:
    for candidate in (item.sku, item.model, item.asin, item.upc, item.product_name):
        norm = _norm_token(candidate)
        if norm:
            return norm
    return "unknown-item"


@dataclass(slots=True)
class StoredItem:
    id: int
    retailer: str
    order_id: str
    sku: str
    dedupe_sku: str
    brand: str
    product_name: str
    model: str
    upc: str
    asin: str
    purchase_date: str
    quantity: int
    unit_price: float | None
    line_total: float | None
    source_path: str
    trusted: bool
    anomalies: list[str]

    def to_extracted(self) -> ExtractedItem:
        return ExtractedItem(
            brand=self.brand,
            product_name=self.product_name,
            model=self.model,
            sku=self.sku,
            upc=self.upc,
            asin=self.asin,
            purchase_date=self.purchase_date,
            retailer=self.retailer,
            order_id=self.order_id,
            quantity=self.quantity,
            unit_price=self.unit_price,
            line_total=self.line_total,
            source_path=self.source_path,
            anomalies=list(self.anomalies),
            trusted=self.trusted,
        )


class InventoryDB:
    """SQLite inventory database with `(retailer, order_id, sku)` deduplication."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    retailer TEXT NOT NULL,
                    order_id TEXT NOT NULL,
                    sku TEXT NOT NULL,
                    dedupe_sku TEXT NOT NULL,
                    norm_retailer TEXT NOT NULL,
                    norm_order_id TEXT NOT NULL,
                    brand TEXT NOT NULL,
                    product_name TEXT NOT NULL,
                    model TEXT NOT NULL DEFAULT '',
                    upc TEXT NOT NULL DEFAULT '',
                    asin TEXT NOT NULL DEFAULT '',
                    purchase_date TEXT NOT NULL DEFAULT '',
                    quantity INTEGER NOT NULL DEFAULT 1,
                    unit_price REAL,
                    line_total REAL,
                    source_path TEXT NOT NULL DEFAULT '',
                    trusted INTEGER NOT NULL DEFAULT 1,
                    anomalies_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    UNIQUE(norm_retailer, norm_order_id, dedupe_sku)
                );

                CREATE TABLE IF NOT EXISTS vehicles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    make TEXT NOT NULL,
                    model TEXT NOT NULL,
                    year INTEGER NOT NULL,
                    vin TEXT NOT NULL DEFAULT '',
                    norm_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ingested_files (
                    sha256 TEXT PRIMARY KEY,
                    source_path TEXT NOT NULL,
                    anomalies_json TEXT NOT NULL DEFAULT '[]',
                    sanitization_flags_json TEXT NOT NULL DEFAULT '[]',
                    ingested_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def upsert_item(self, item: ExtractedItem) -> tuple[int, bool]:
        """Insert item or deduplicate by `(retailer, order_id, sku)`.

        Returns `(item_id, inserted_new)`.
        """
        norm_ret = _norm_token(item.retailer) or "unknown-retailer"
        norm_ord = _norm_token(item.order_id) or _norm_token(Path(item.source_path).stem) or "no-order"
        dedupe_sku = compute_dedupe_sku(item)
        now = datetime.now(timezone.utc).isoformat()
        anoms_json = json.dumps(item.anomalies, ensure_ascii=False)

        with self._connect() as conn:
            existing = conn.execute(
                """
                SELECT id FROM items
                WHERE norm_retailer = ? AND norm_order_id = ? AND dedupe_sku = ?
                """,
                (norm_ret, norm_ord, dedupe_sku),
            ).fetchone()
            if existing is not None:
                return int(existing["id"]), False

            cur = conn.execute(
                """
                INSERT INTO items (
                    retailer, order_id, sku, dedupe_sku, norm_retailer, norm_order_id,
                    brand, product_name, model, upc, asin, purchase_date,
                    quantity, unit_price, line_total, source_path,
                    trusted, anomalies_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.retailer,
                    item.order_id,
                    item.sku,
                    dedupe_sku,
                    norm_ret,
                    norm_ord,
                    item.brand,
                    item.product_name,
                    item.model,
                    item.upc,
                    item.asin,
                    item.purchase_date,
                    item.quantity,
                    item.unit_price,
                    item.line_total,
                    item.source_path,
                    1 if item.trusted else 0,
                    anoms_json,
                    now,
                ),
            )
            return int(cur.lastrowid or 0), True

    def list_items(self, *, trusted_only: bool = False) -> list[StoredItem]:
        query = "SELECT * FROM items"
        if trusted_only:
            query += " WHERE trusted = 1"
        query += " ORDER BY id ASC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [
            StoredItem(
                id=int(r["id"]),
                retailer=str(r["retailer"]),
                order_id=str(r["order_id"]),
                sku=str(r["sku"]),
                dedupe_sku=str(r["dedupe_sku"]),
                brand=str(r["brand"]),
                product_name=str(r["product_name"]),
                model=str(r["model"]),
                upc=str(r["upc"]),
                asin=str(r["asin"]),
                purchase_date=str(r["purchase_date"]),
                quantity=int(r["quantity"]),
                unit_price=float(r["unit_price"]) if r["unit_price"] is not None else None,
                line_total=float(r["line_total"]) if r["line_total"] is not None else None,
                source_path=str(r["source_path"]),
                trusted=bool(r["trusted"]),
                anomalies=list(json.loads(r["anomalies_json"] or "[]")),
            )
            for r in rows
        ]

    def upsert_vehicle(self, vehicle: VehicleRecord) -> bool:
        norm_key = f"{_norm_token(vehicle.make)}:{_norm_token(vehicle.model)}:{vehicle.year}:{_norm_token(vehicle.vin)}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO vehicles (make, model, year, vin, norm_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (vehicle.make, vehicle.model, vehicle.year, vehicle.vin, norm_key, now),
            )
            return cur.rowcount > 0

    def list_vehicles(self) -> list[VehicleRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT make, model, year, vin FROM vehicles ORDER BY id ASC").fetchall()
        return [
            VehicleRecord(
                make=str(r["make"]),
                model=str(r["model"]),
                year=int(r["year"]),
                vin=str(r["vin"]),
            )
            for r in rows
        ]

    def is_file_ingested(self, sha256: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM ingested_files WHERE sha256 = ?", (sha256,)
            ).fetchone()
            return row is not None

    def record_ingested_file(
        self,
        *,
        sha256: str,
        source_path: str,
        anomalies: list[str],
        sanitization_flags: list[str],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ingested_files
                (sha256, source_path, anomalies_json, sanitization_flags_json, ingested_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    sha256,
                    source_path,
                    json.dumps(anomalies, ensure_ascii=False),
                    json.dumps(sanitization_flags, ensure_ascii=False),
                    now,
                ),
            )

    def get_meta(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row is not None else default

    def set_meta(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                (key, value),
            )
