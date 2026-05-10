import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app import models
from .source_manager import build_adapters_for_indicator

logger = logging.getLogger(__name__)


def query_local_cache(db: Session, indicator: str, indicator_type: str):
    now = datetime.utcnow()
    return (
        db.query(models.ThreatIntel)
        .filter(models.ThreatIntel.indicator == indicator)
        .filter(models.ThreatIntel.indicator_type == indicator_type)
        .filter(
            or_(
                models.ThreatIntel.expires_at.is_(None),
                models.ThreatIntel.expires_at >= now,
            )
        )
        .order_by(models.ThreatIntel.fetched_at.desc(), models.ThreatIntel.id.desc())
        .all()
    )


def save_intel_records(db: Session, records: list[dict]):
    if not records:
        return

    keys = {
        (
            record["indicator"],
            record["indicator_type"],
            record["source_name"],
        )
        for record in records
    }

    indicators = {k[0] for k in keys}
    indicator_types = {k[1] for k in keys}
    source_names = {k[2] for k in keys}

    existing_rows = (
        db.query(models.ThreatIntel)
        .filter(models.ThreatIntel.indicator.in_(indicators))
        .filter(models.ThreatIntel.indicator_type.in_(indicator_types))
        .filter(models.ThreatIntel.source_name.in_(source_names))
        .all()
    )

    existing_map = {
        (row.indicator, row.indicator_type, row.source_name): row
        for row in existing_rows
    }

    for record in records:
        key = (
            record["indicator"],
            record["indicator_type"],
            record["source_name"],
        )
        row = existing_map.get(key)

        if row:
            row.severity = record.get("severity", "unknown")
            row.summary = record.get("summary", "")
            row.raw_json = json.dumps(record.get("raw_json", {}), ensure_ascii=False)
            row.fetched_at = record.get("fetched_at")
            row.expires_at = record.get("expires_at")
        else:
            db.add(
                models.ThreatIntel(
                    indicator=record["indicator"],
                    indicator_type=record["indicator_type"],
                    source_name=record["source_name"],
                    severity=record.get("severity", "unknown"),
                    summary=record.get("summary", ""),
                    raw_json=json.dumps(record.get("raw_json", {}), ensure_ascii=False),
                    fetched_at=record.get("fetched_at"),
                    expires_at=record.get("expires_at"),
                )
            )

    db.commit()


def aggregate_external(db: Session, indicator: str, indicator_type: str) -> list[dict]:
    adapters = build_adapters_for_indicator(db, indicator_type)
    results = []

    if not adapters:
        return results

    with ThreadPoolExecutor(max_workers=max(1, len(adapters))) as executor:
        futures = {
            executor.submit(adapter.query, indicator, indicator_type): adapter
            for adapter in adapters
        }

        for future in as_completed(futures):
            adapter = futures[future]
            try:
                item = future.result()
                if item:
                    results.append(item)
            except Exception as exc:
                logger.exception(
                    "External source query failed: %s, indicator=%s, type=%s, error=%s",
                    type(adapter).__name__,
                    indicator,
                    indicator_type,
                    exc,
                )
                results.append(
                    {
                        "source_name": "error",
                        "indicator": indicator,
                        "indicator_type": indicator_type,
                        "severity": "unknown",
                        "summary": f"外部源查询失败: {exc}",
                        "raw_json": {"error": str(exc)},
                        "fetched_at": datetime.utcnow(),
                        "expires_at": datetime.utcnow(),
                    }
                )

    valid_results = [r for r in results if r.get("source_name") != "error"]
    if valid_results:
        save_intel_records(db, valid_results)

    return results