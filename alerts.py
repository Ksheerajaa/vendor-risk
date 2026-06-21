"""alerts.py — operational alerts computed against AS_OF (§6).

Alert types:
  CERT_EXPIRING      one per cert expiring within CERT_EXPIRY_WARN_DAYS (not yet expired)
  CONTRACT_EXPIRING  contract ending within CONTRACT_EXPIRY_WARN_DAYS
  AUDIT_OVERDUE      last audit older than AUDIT_STALE_DAYS
  ACTIVE_BREACH      breach in {Recent_Breach_12mo, Under_Investigation}
"""
from __future__ import annotations

import config


def vendor_alerts(vendor: dict, as_of=config.AS_OF) -> list[dict]:
    """Return the list of alerts for a single vendor dict."""
    alerts: list[dict] = []
    vid, vname = vendor["vendor_id"], vendor["vendor_name"]

    def mk(alert_type, detail, severity, due_in_days):
        return {
            "vendor_id": vid,
            "vendor_name": vname,
            "alert_type": alert_type,
            "detail": detail,
            "severity": severity,
            "due_in_days": due_in_days,
        }

    # --- certs expiring soon (not yet expired) -------------------------------
    for name, exp in vendor["certs"]:
        if exp is None:
            continue
        days = (exp - as_of).days
        if 0 <= days <= config.CERT_EXPIRY_WARN_DAYS:
            alerts.append(mk(
                "CERT_EXPIRING",
                f"{name} certification expires {exp.isoformat()} ({days}d)",
                "HIGH" if days <= 30 else "MEDIUM",
                days,
            ))

    # --- contract expiring soon ----------------------------------------------
    ce = vendor.get("contract_end")
    if ce is not None:
        days = (ce - as_of).days
        if 0 <= days <= config.CONTRACT_EXPIRY_WARN_DAYS:
            alerts.append(mk(
                "CONTRACT_EXPIRING",
                f"Contract ends {ce.isoformat()} ({days}d)",
                "HIGH" if days <= 30 else "MEDIUM",
                days,
            ))

    # --- audit overdue -------------------------------------------------------
    la = vendor.get("last_audit")
    if la is not None:
        age = (as_of - la).days
        if age > config.AUDIT_STALE_DAYS:
            alerts.append(mk(
                "AUDIT_OVERDUE",
                f"Last audit {la.isoformat()} ({age}d ago, > {config.AUDIT_STALE_DAYS}d)",
                "MEDIUM",
                -age,  # negative: already overdue, more negative = more overdue
            ))

    # --- active breach -------------------------------------------------------
    if vendor["breach_status"] in ("Recent_Breach_12mo", "Under_Investigation"):
        sev = "CRITICAL" if vendor["breach_status"] == "Under_Investigation" else "HIGH"
        alerts.append(mk(
            "ACTIVE_BREACH",
            f"Breach status: {vendor['breach_status']}",
            sev,
            0,
        ))

    return alerts


def all_alerts(vendors: list[dict]) -> list[dict]:
    """Collect and sort all alerts across vendors: severity desc, due_in_days asc."""
    out: list[dict] = []
    for v in vendors:
        out.extend(vendor_alerts(v))
    out.sort(key=lambda a: (-config.SEVERITY_RANK.get(a["severity"], 0), a["due_in_days"]))
    return out


if __name__ == "__main__":
    from collections import Counter

    import data_loader

    vendors = data_loader.load_vendors()
    alerts = all_alerts(vendors)
    print(f"Total alerts: {len(alerts)}")
    print("By type:", dict(Counter(a["alert_type"] for a in alerts)))
    print("\nTop 10 alerts:")
    for a in alerts[:10]:
        print(f"  [{a['severity']:8s}] {a['vendor_id']} {a['alert_type']:18s} {a['detail']}")
