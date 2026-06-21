"""data_loader.py — load the vendor registry and parse certs/dates.

Produces a list of normalised vendor dicts. Parsing is deliberately tolerant:
malformed cert tokens are skipped rather than crashing the pipeline, because a
real registry is messy (the whole point of the problem).
"""
from __future__ import annotations

import csv
from datetime import date, datetime
from typing import Optional

import config


def _parse_date(value: str) -> Optional[date]:
    """Parse an ISO date string (YYYY-MM-DD). Return None if blank/invalid."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return None


def _parse_certs(raw: str) -> list[tuple[str, Optional[date]]]:
    """Parse pipe-separated `NAME:YYYY-MM-DD` cert tokens.

    Returns a list of (name, expiry_date) tuples in input order (order is
    preserved because the ground-truth explanation lists certs in input order).
    """
    certs: list[tuple[str, Optional[date]]] = []
    raw = (raw or "").strip()
    if not raw:
        return certs
    for token in raw.split("|"):
        token = token.strip()
        if not token or ":" not in token:
            continue
        # rsplit on the first colon only — names never contain ':', dates do not.
        name, _, datestr = token.partition(":")
        certs.append((name.strip(), _parse_date(datestr)))
    return certs


def load_vendors(path: str = config.VENDOR_CSV) -> list[dict]:
    """Load and normalise the vendor registry into a list of dicts.

    Each dict carries the raw fields plus parsed helpers:
      certs            : list[(name, expiry_date|None)]
      contract_end     : date|None
      last_audit       : date|None
      risk_score       : int
      annual_spend     : int
    """
    vendors: list[dict] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            certs = _parse_certs(row.get("compliance_certifications", ""))
            try:
                risk_score = int(row.get("risk_score") or 0)
            except ValueError:
                risk_score = 0
            try:
                annual_spend = int(row.get("annual_spend") or 0)
            except ValueError:
                annual_spend = 0

            vendors.append(
                {
                    "vendor_id": row.get("vendor_id", "").strip(),
                    "vendor_name": row.get("vendor_name", "").strip(),
                    "vendor_type": row.get("vendor_type", "").strip(),
                    "contact_name": row.get("contact_name", "").strip(),
                    "contact_email": row.get("contact_email", "").strip(),
                    "compliance_certifications": row.get("compliance_certifications", "").strip(),
                    "data_access_scope": row.get("data_access_scope", "").strip(),
                    "risk_score": risk_score,
                    "breach_status": row.get("breach_status", "").strip(),
                    "annual_spend": annual_spend,
                    "contract_end_date": row.get("contract_end_date", "").strip(),
                    "last_audit_date": row.get("last_audit_date", "").strip(),
                    # parsed helpers
                    "certs": certs,
                    "contract_end": _parse_date(row.get("contract_end_date", "")),
                    "last_audit": _parse_date(row.get("last_audit_date", "")),
                }
            )
    return vendors


if __name__ == "__main__":
    vs = load_vendors()
    print(f"Loaded {len(vs)} vendors.")
    sample = vs[0]
    print("First vendor:")
    for k in ("vendor_id", "vendor_name", "vendor_type", "data_access_scope",
              "risk_score", "breach_status", "contract_end", "last_audit"):
        print(f"  {k:20s}: {sample[k]}")
    print(f"  certs               : {sample['certs']}")
