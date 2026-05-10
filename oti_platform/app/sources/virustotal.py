from datetime import datetime, timedelta

import requests

from .base import BaseSourceAdapter


class VirusTotalAdapter(BaseSourceAdapter):
    def query(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type not in {"ip", "domain", "md5", "sha1", "sha256", "url"}:
            raise ValueError("VirusTotal unsupported indicator type")

        api_key = self.config.api_key if self.config else None
        headers = {
            "x-apikey": api_key or "",
            "accept": "application/json",
        }

        base_url = (self.config.base_url if self.config and self.config.base_url else "https://www.virustotal.com/api/v3/search").strip()

        try:
            resp = requests.get(base_url, headers=headers, params={"query": indicator}, timeout=20)
            resp.raise_for_status()
            payload = resp.json()
        except requests.RequestException as exc:
            return {
                "source_name": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "severity": "unknown",
                "summary": f"VirusTotal 查询失败: {exc}",
                "raw_json": {"error": str(exc)},
                "fetched_at": datetime.utcnow(),
                "expires_at": datetime.utcnow() + timedelta(minutes=30),
            }

        data = payload.get("data", [])
        if not data:
            return {
                "source_name": "virustotal",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "severity": "low",
                "summary": "VirusTotal 未命中该指标",
                "raw_json": payload,
                "fetched_at": datetime.utcnow(),
                "expires_at": datetime.utcnow() + timedelta(hours=12),
            }

        obj = data[0]
        attrs = obj.get("attributes", {}) if isinstance(obj, dict) else {}

        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)

        score = malicious + suspicious
        if score >= 10:
            severity = "high"
        elif score >= 1:
            severity = "medium"
        else:
            severity = "low"

        summary = (
            f"VirusTotal 命中对象，malicious={malicious}，"
            f"suspicious={suspicious}"
        )

        raw_json = {
            "type": obj.get("type"),
            "id": obj.get("id"),
            "last_analysis_stats": stats,
            "reputation": attrs.get("reputation"),
            "categories": attrs.get("categories"),
            "tags": attrs.get("tags"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        }

        return {
            "source_name": "virustotal",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": summary,
            "raw_json": raw_json,
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=12),
        }