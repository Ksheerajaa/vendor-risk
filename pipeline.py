"""pipeline.py — orchestrate loader -> detect -> score -> alerts.

Returns an enriched, ranked risk register (list of dicts). This is the single
entry point used by the dashboard, the report, and any export.
"""
from __future__ import annotations

import config
import data_loader
from alerts import vendor_alerts
from detection import classify
from scoring import composite_score


def build_register(path: str = config.VENDOR_CSV) -> list[dict]:
    """Build the full enriched register, sorted by the §5 final sort key."""
    vendors = data_loader.load_vendors(path)
    register: list[dict] = []

    for v in vendors:
        det = classify(v)
        sc = composite_score(v, det["expired_certs"])
        alerts = vendor_alerts(v)

        row = dict(v)  # copy raw fields
        # strip non-serialisable parsed helpers into iso strings for templates
        row["certs_parsed"] = [
            {"name": n, "expiry": e.isoformat() if e else None} for n, e in v["certs"]
        ]
        row.pop("certs", None)
        row["contract_end"] = v["contract_end"].isoformat() if v["contract_end"] else None
        row["last_audit"] = v["last_audit"].isoformat() if v["last_audit"] else None

        row.update(
            anomaly_type=det["anomaly_type"],
            severity=det["severity"],
            is_anomaly=det["is_anomaly"],
            explanation=det["explanation"],
            expired_certs=det["expired_certs"],
            composite=sc["composite"],
            score_breakdown=sc["score_breakdown"],
            severity_rank=config.SEVERITY_RANK[det["severity"]],
            severity_color=config.SEVERITY_COLOR[det["severity"]],
            remediation=config.REMEDIATION[det["anomaly_type"]],
            alerts=alerts,
        )
        register.append(row)

    # final sort: severity desc, composite desc, annual_spend desc
    register.sort(
        key=lambda r: (r["severity_rank"], r["composite"], r["annual_spend"]),
        reverse=True,
    )
    return register


def summary(register: list[dict]) -> dict:
    """Portfolio-level KPIs for the dashboard header and report exec summary."""
    from collections import Counter
    from datetime import timedelta

    total = len(register)
    by_sev = Counter(r["severity"] for r in register)
    by_type = Counter(r["anomaly_type"] for r in register)
    by_vtype = Counter(r["vendor_type"] for r in register)
    by_breach = Counter(r["breach_status"] for r in register)
    flagged = sum(r["is_anomaly"] for r in register)

    # certs expiring within 30 days of AS_OF
    cutoff = config.AS_OF + timedelta(days=30)
    certs_30 = 0
    for r in register:
        for c in r["certs_parsed"]:
            if c["expiry"]:
                from datetime import date
                exp = date.fromisoformat(c["expiry"])
                if config.AS_OF <= exp <= cutoff:
                    certs_30 += 1

    active_breaches = sum(
        1 for r in register
        if r["breach_status"] in ("Recent_Breach_12mo", "Under_Investigation")
    )

    _pct = lambda n: round(n / total * 100, 1) if total else 0
    return {
        "total": total,
        "flagged": flagged,
        "flagged_pct": _pct(flagged),
        "critical": by_sev.get("CRITICAL", 0),
        "critical_pct": _pct(by_sev.get("CRITICAL", 0)),
        "high": by_sev.get("HIGH", 0),
        "high_pct": _pct(by_sev.get("HIGH", 0)),
        "breach_pct": _pct(active_breaches),
        "medium": by_sev.get("MEDIUM", 0),
        "low": by_sev.get("LOW", 0),
        "none": by_sev.get("NONE", 0),
        "by_severity": dict(by_sev),
        "by_type": dict(by_type),
        "by_vendor_type": dict(by_vtype),
        "by_breach": dict(by_breach),
        "certs_expiring_30d": certs_30,
        "active_breaches": active_breaches,
        "as_of": config.AS_OF.isoformat(),
    }


if __name__ == "__main__":
    reg = build_register()
    s = summary(reg)
    print("Portfolio summary:")
    for k, v in s.items():
        print(f"  {k:20s}: {v}")
    print("\nTop 5 vendors in register:")
    for r in reg[:5]:
        print(f"  {r['vendor_id']}  {r['severity']:9s}  comp={r['composite']:5.1f}  "
              f"{r['anomaly_type']:30s}  {r['vendor_name']}")
