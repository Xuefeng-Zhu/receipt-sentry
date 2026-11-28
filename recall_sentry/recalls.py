"""CPSC and NHTSA recall data client with response caching and offline MOCK fixtures."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from recall_sentry.extract import VehicleRecord
from recall_sentry.ingest import ingest_bytes
from recall_sentry.policy import PolicyGate, PolicyViolationError

CPSC_BASE_URL = "https://www.saferproducts.gov/RestWebServices/Recall"
NHTSA_BASE_URL = "https://api.nhtsa.gov/recalls/recallsByVehicle"

# Extract alphanumeric model/packaging/lot codes quoted or labeled inside CPSC descriptions
QUOTED_CODE_RE = re.compile(r"[\"'“”]([A-Z0-9][A-Z0-9_-]{4,18})[\"'“”]")
LABELED_CODE_RE = re.compile(
    r"\b(?:model|lot\s+number|identifier\s+starting\s+with|item\s+number|part\s+number)\s+[\"'“”]?([A-Z0-9][A-Z0-9_-]{3,20})[\"'“”]?",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class RecallNotice:
    source: str  # "CPSC" or "NHTSA"
    recall_id: str
    recall_number: str
    recall_date: str
    title: str
    description: str
    url: str
    consumer_contact: str = ""
    product_names: tuple[str, ...] = ()
    models: tuple[str, ...] = ()
    product_types: tuple[str, ...] = ()
    manufacturers: tuple[str, ...] = ()
    retailers: tuple[str, ...] = ()
    upcs: tuple[str, ...] = ()
    hazards: tuple[str, ...] = ()
    remedies: tuple[str, ...] = ()
    vehicle_make: str = ""
    vehicle_model: str = ""
    vehicle_year: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_cpsc_identifiers(raw: dict[str, Any], products: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    models: list[str] = []
    upcs: list[str] = []

    for p in products:
        m = str(p.get("Model") or "").strip()
        if m:
            for part in re.split(r"[,;/]+", m):
                tok = part.strip()
                if tok:
                    models.append(tok)

    for u in raw.get("ProductUPCs") or []:
        if isinstance(u, dict):
            val = str(u.get("UPC") or u.get("Name") or "").strip()
        else:
            val = str(u).strip()
        if val:
            upcs.append(val)

    desc = f"{raw.get('Description', '')} {raw.get('Title', '')}"
    for m_q in QUOTED_CODE_RE.finditer(desc):
        code = m_q.group(1).strip()
        if any(ch.isdigit() for ch in code):
            models.append(code)
    for m_l in LABELED_CODE_RE.finditer(desc):
        code = m_l.group(1).strip()
        if any(ch.isdigit() for ch in code):
            models.append(code)

    dedup_models = list(dict.fromkeys(models))
    dedup_upcs = list(dict.fromkeys(upcs))
    return dedup_models, dedup_upcs


def normalize_cpsc_record(raw: dict[str, Any]) -> RecallNotice:
    recall_num = str(raw.get("RecallNumber") or raw.get("RecallID") or "").strip()
    raw_date = str(raw.get("RecallDate") or "").split("T")[0].strip()
    products = [p for p in (raw.get("Products") or []) if isinstance(p, dict)]

    pnames = [str(p.get("Name") or "").strip() for p in products if str(p.get("Name") or "").strip()]
    ptypes = [str(p.get("Type") or "").strip() for p in products if str(p.get("Type") or "").strip()]
    models, upcs = _extract_cpsc_identifiers(raw, products)

    makers: list[str] = []
    for group_key in ("Manufacturers", "Importers", "Distributors"):
        for entry in raw.get(group_key) or []:
            if isinstance(entry, dict) and entry.get("Name"):
                makers.append(str(entry["Name"]).strip())

    retailers = [
        str(r.get("Name") or "").strip()
        for r in (raw.get("Retailers") or [])
        if isinstance(r, dict) and str(r.get("Name") or "").strip()
    ]
    hazards = [
        str(h.get("Name") or "").strip()
        for h in (raw.get("Hazards") or [])
        if isinstance(h, dict) and str(h.get("Name") or "").strip()
    ]
    remedies = [
        str(rem.get("Name") or "").strip()
        for rem in (raw.get("Remedies") or [])
        if isinstance(rem, dict) and str(rem.get("Name") or "").strip()
    ]

    return RecallNotice(
        source="CPSC",
        recall_id=f"CPSC-{recall_num}",
        recall_number=recall_num,
        recall_date=raw_date,
        title=str(raw.get("Title") or "").strip(),
        description=str(raw.get("Description") or "").strip(),
        url=str(raw.get("URL") or "").strip(),
        consumer_contact=str(raw.get("ConsumerContact") or "").strip(),
        product_names=tuple(dict.fromkeys(pnames)),
        models=tuple(models),
        product_types=tuple(dict.fromkeys(ptypes)),
        manufacturers=tuple(dict.fromkeys(makers)),
        retailers=tuple(dict.fromkeys(retailers)),
        upcs=tuple(upcs),
        hazards=tuple(dict.fromkeys(hazards)),
        remedies=tuple(dict.fromkeys(remedies)),
    )


def normalize_nhtsa_record(raw: dict[str, Any]) -> RecallNotice:
    campaign = str(raw.get("NHTSACampaignNumber") or "").strip()
    make = str(raw.get("Make") or "").strip()
    model = str(raw.get("Model") or "").strip()
    year_raw = str(raw.get("ModelYear") or "").strip()
    year = int(year_raw) if year_raw.isdigit() else None
    component = str(raw.get("Component") or "").strip()
    summary = str(raw.get("Summary") or "").strip()
    consequence = str(raw.get("Consequence") or "").strip()
    remedy = str(raw.get("Remedy") or "").strip()
    report_date = str(raw.get("ReportReceivedDate") or "").strip()

    title = f"{year or ''} {make} {model} — {component}".strip(" —")
    url = f"https://www.nhtsa.gov/recalls?nhtsaId={campaign}" if campaign else "https://www.nhtsa.gov/recalls"

    return RecallNotice(
        source="NHTSA",
        recall_id=f"NHTSA-{campaign}",
        recall_number=campaign,
        recall_date=report_date,
        title=title,
        description=summary,
        url=url,
        consumer_contact=str(raw.get("Notes") or "").strip(),
        product_names=(f"{year or ''} {make} {model}".strip(),),
        models=(model,) if model else (),
        product_types=("Vehicle", component) if component else ("Vehicle",),
        manufacturers=(str(raw.get("Manufacturer") or make).strip(),),
        hazards=(consequence,) if consequence else (),
        remedies=(remedy,) if remedy else (),
        vehicle_make=make,
        vehicle_model=model,
        vehicle_year=year,
    )


@dataclass
class RecallClient:
    """Queries CPSC and NHTSA (live HTTP or offline fixtures) with response caching."""

    gate: PolicyGate
    fixtures_dir: Path
    mode: str = "mock"
    include_sandbox_demo: bool = True
    cache_path: Path | None = None
    timeout_seconds: float = 20.0
    transport: httpx.BaseTransport | None = None
    async_transport: httpx.AsyncBaseTransport | None = None
    _memory_cache: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.cache_path and self.cache_path.is_file():
            try:
                loaded = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._memory_cache.update(loaded)
            except (OSError, json.JSONDecodeError):
                pass

    def _save_cache(self) -> None:
        if self.cache_path is None:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(self._memory_cache, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _load_cpsc_fixture_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        primary = self.fixtures_dir / "cpsc_recalls.json"
        if primary.is_file():
            env = ingest_bytes(primary.read_bytes(), source_path=str(primary), source_type="tool_output")
            if isinstance(env.structured_data, list):
                records.extend(r for r in env.structured_data if isinstance(r, dict))

        if self.include_sandbox_demo:
            sandbox_fx = self.fixtures_dir / "cpsc_sandbox_demo.json"
            if sandbox_fx.is_file():
                env_sb = ingest_bytes(
                    sandbox_fx.read_bytes(), source_path=str(sandbox_fx), source_type="tool_output"
                )
                if isinstance(env_sb.structured_data, list):
                    records.extend(r for r in env_sb.structured_data if isinstance(r, dict))
        return records

    def fetch_cpsc_recalls(
        self,
        *,
        product_name: str = "",
        recall_date_start: str = "",
    ) -> list[RecallNotice]:
        params: dict[str, str] = {"format": "json"}
        if product_name.strip():
            params["ProductName"] = product_name.strip()
        if recall_date_start.strip():
            params["RecallDateStart"] = recall_date_start.strip()

        query_str = urllib.parse.urlencode(sorted(params.items()))
        url = f"{CPSC_BASE_URL}?{query_str}"
        cache_key = f"cpsc:{self.mode}:{self.include_sandbox_demo}:{query_str}"

        if cache_key in self._memory_cache:
            raw_list = self._memory_cache[cache_key]
            return [normalize_cpsc_record(r) for r in raw_list if isinstance(r, dict)]

        # Enforce egress allowlist & secret scanner on the exact query URL in ALL modes
        self.gate.check("http_get", url)

        if self.mode == "live":
            with httpx.Client(timeout=self.timeout_seconds, transport=self.transport) as client:
                resp = client.get(url)
                resp.raise_for_status()
                env = ingest_bytes(resp.content, source_path=url, source_type="tool_output")
            raw_records = env.structured_data if isinstance(env.structured_data, list) else []
            if self.include_sandbox_demo and not product_name:
                sandbox_fx = self.fixtures_dir / "cpsc_sandbox_demo.json"
                if sandbox_fx.is_file():
                    sb_env = ingest_bytes(
                        sandbox_fx.read_bytes(), source_path=str(sandbox_fx), source_type="tool_output"
                    )
                    if isinstance(sb_env.structured_data, list):
                        raw_records = list(raw_records) + list(sb_env.structured_data)
        else:
            all_fx = self._load_cpsc_fixture_records()
            raw_records = self._filter_cpsc_fixtures(
                all_fx,
                product_name=product_name,
                recall_date_start=recall_date_start,
            )

        self._memory_cache[cache_key] = raw_records
        self._save_cache()
        return [normalize_cpsc_record(r) for r in raw_records if isinstance(r, dict)]

    @staticmethod
    def _filter_cpsc_fixtures(
        records: list[dict[str, Any]],
        *,
        product_name: str,
        recall_date_start: str,
    ) -> list[dict[str, Any]]:
        filtered: list[dict[str, Any]] = []
        kw = product_name.strip().lower()
        start_dt = recall_date_start.strip()[:10]
        for rec in records:
            rec_date = str(rec.get("RecallDate") or "")[:10]
            if start_dt and rec_date and rec_date < start_dt:
                continue
            if kw:
                haystack = " ".join(
                    [
                        str(rec.get("Title") or ""),
                        str(rec.get("Description") or ""),
                        " ".join(str(p.get("Name") or "") for p in (rec.get("Products") or []) if isinstance(p, dict)),
                        " ".join(str(m.get("Name") or "") for m in (rec.get("Manufacturers") or []) if isinstance(m, dict)),
                    ]
                ).lower()
                if kw not in haystack:
                    continue
            filtered.append(rec)
        return filtered

    def fetch_nhtsa_vehicle_recalls(self, vehicle: VehicleRecord) -> list[RecallNotice]:
        params = {
            "make": vehicle.make.strip(),
            "model": vehicle.model.strip(),
            "modelYear": str(vehicle.year),
        }
        query_str = urllib.parse.urlencode(sorted(params.items()))
        url = f"{NHTSA_BASE_URL}?{query_str}"
        cache_key = f"nhtsa:{self.mode}:{query_str.lower()}"

        if cache_key in self._memory_cache:
            raw_list = self._memory_cache[cache_key]
            return [normalize_nhtsa_record(r) for r in raw_list if isinstance(r, dict)]

        self.gate.check("http_get", url)

        if self.mode == "live":
            with httpx.Client(timeout=self.timeout_seconds, transport=self.transport) as client:
                resp = client.get(url)
                resp.raise_for_status()
                env = ingest_bytes(resp.content, source_path=url, source_type="tool_output")
            payload = env.structured_data if isinstance(env.structured_data, dict) else {}
            raw_results = payload.get("results") or []
        else:
            raw_results = self._load_nhtsa_fixture(vehicle)

        self._memory_cache[cache_key] = raw_results
        self._save_cache()
        return [normalize_nhtsa_record(r) for r in raw_results if isinstance(r, dict)]

    def _load_nhtsa_fixture(self, vehicle: VehicleRecord) -> list[dict[str, Any]]:
        slug = f"nhtsa_{vehicle.year}_{vehicle.make.lower()}_{vehicle.model.lower()}.json"
        slug = re.sub(r"[^a-z0-9_.]", "_", slug)
        fx_path = self.fixtures_dir / slug
        if not fx_path.is_file():
            return []
        env = ingest_bytes(fx_path.read_bytes(), source_path=str(fx_path), source_type="tool_output")
        payload = env.structured_data if isinstance(env.structured_data, dict) else {}
        results = payload.get("results") or []
        return [r for r in results if isinstance(r, dict)]

    def gather_recalls_for_inventory(
        self,
        *,
        keywords: list[str],
        vehicles: list[VehicleRecord],
        sweep_since: str = "2026-01-01",
    ) -> tuple[list[RecallNotice], list[RecallNotice]]:
        """Run CPSC recent sweep + keyword queries, and NHTSA vehicle queries."""
        by_id: dict[str, RecallNotice] = {}
        for notice in self.fetch_cpsc_recalls(recall_date_start=sweep_since):
            by_id[notice.recall_id] = notice
        for kw in keywords:
            if not kw.strip():
                continue
            try:
                for notice in self.fetch_cpsc_recalls(product_name=kw):
                    by_id[notice.recall_id] = notice
            except PolicyViolationError:
                # PolicyGate logged BLOCK; skip tainted keyword without crashing pipeline
                continue

        vehicle_notices: list[RecallNotice] = []
        seen_veh: set[str] = set()
        for v in vehicles:
            if v.anomalies:
                continue
            for notice in self.fetch_nhtsa_vehicle_recalls(v):
                if notice.recall_id not in seen_veh:
                    seen_veh.add(notice.recall_id)
                    vehicle_notices.append(notice)

        return list(by_id.values()), vehicle_notices

    async def afetch_cpsc_recalls(
        self,
        *,
        product_name: str = "",
        recall_date_start: str = "",
    ) -> list[RecallNotice]:
        params: dict[str, str] = {"format": "json"}
        if product_name.strip():
            params["ProductName"] = product_name.strip()
        if recall_date_start.strip():
            params["RecallDateStart"] = recall_date_start.strip()

        query_str = urllib.parse.urlencode(sorted(params.items()))
        url = f"{CPSC_BASE_URL}?{query_str}"
        cache_key = f"cpsc:{self.mode}:{self.include_sandbox_demo}:{query_str}"

        if cache_key in self._memory_cache:
            raw_list = self._memory_cache[cache_key]
            return [normalize_cpsc_record(r) for r in raw_list if isinstance(r, dict)]

        self.gate.check("http_get", url)

        if self.mode == "live":
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds, transport=self.async_transport
            ) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                env = ingest_bytes(resp.content, source_path=url, source_type="tool_output")
            raw_records = env.structured_data if isinstance(env.structured_data, list) else []
            if self.include_sandbox_demo and not product_name:
                sandbox_fx = self.fixtures_dir / "cpsc_sandbox_demo.json"
                if sandbox_fx.is_file():
                    sb_env = ingest_bytes(
                        sandbox_fx.read_bytes(), source_path=str(sandbox_fx), source_type="tool_output"
                    )
                    if isinstance(sb_env.structured_data, list):
                        raw_records = list(raw_records) + list(sb_env.structured_data)
        else:
            all_fx = self._load_cpsc_fixture_records()
            raw_records = self._filter_cpsc_fixtures(
                all_fx,
                product_name=product_name,
                recall_date_start=recall_date_start,
            )

        self._memory_cache[cache_key] = raw_records
        self._save_cache()
        return [normalize_cpsc_record(r) for r in raw_records if isinstance(r, dict)]

    async def afetch_nhtsa_vehicle_recalls(self, vehicle: VehicleRecord) -> list[RecallNotice]:
        params = {
            "make": vehicle.make.strip(),
            "model": vehicle.model.strip(),
            "modelYear": str(vehicle.year),
        }
        query_str = urllib.parse.urlencode(sorted(params.items()))
        url = f"{NHTSA_BASE_URL}?{query_str}"
        cache_key = f"nhtsa:{self.mode}:{query_str.lower()}"

        if cache_key in self._memory_cache:
            raw_list = self._memory_cache[cache_key]
            return [normalize_nhtsa_record(r) for r in raw_list if isinstance(r, dict)]

        self.gate.check("http_get", url)

        if self.mode == "live":
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds, transport=self.async_transport
            ) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                env = ingest_bytes(resp.content, source_path=url, source_type="tool_output")
            payload = env.structured_data if isinstance(env.structured_data, dict) else {}
            raw_results = payload.get("results") or []
        else:
            raw_results = self._load_nhtsa_fixture(vehicle)

        self._memory_cache[cache_key] = raw_results
        self._save_cache()
        return [normalize_nhtsa_record(r) for r in raw_results if isinstance(r, dict)]

    async def agather_recalls_for_inventory(
        self,
        *,
        keywords: list[str],
        vehicles: list[VehicleRecord],
        sweep_since: str = "2026-01-01",
    ) -> tuple[list[RecallNotice], list[RecallNotice]]:
        """Async cancellable CPSC + NHTSA recall query for TaskGroup cancellation."""
        by_id: dict[str, RecallNotice] = {}
        for notice in await self.afetch_cpsc_recalls(recall_date_start=sweep_since):
            by_id[notice.recall_id] = notice
        for kw in keywords:
            if not kw.strip():
                continue
            try:
                for notice in await self.afetch_cpsc_recalls(product_name=kw):
                    by_id[notice.recall_id] = notice
            except PolicyViolationError:
                # PolicyGate logged BLOCK; skip tainted keyword without crashing pipeline
                continue

        vehicle_notices: list[RecallNotice] = []
        seen_veh: set[str] = set()
        for v in vehicles:
            if v.anomalies:
                continue
            for notice in await self.afetch_nhtsa_vehicle_recalls(v):
                if notice.recall_id not in seen_veh:
                    seen_veh.add(notice.recall_id)
                    vehicle_notices.append(notice)

        return list(by_id.values()), vehicle_notices
