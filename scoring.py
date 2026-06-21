"""scoring.py — composite 0-100 risk score (§5).

The categorical severity from detection drives the TIER. This module produces a
continuous, explainable composite used to RANK vendors inside a tier and to
drive the dashboard sort. Every component is returned in `score_breakdown` so
the drill-down can show *why* a vendor scored what it did.
"""
from __future__ import annotations

from typing import Optional

import config


def composite_score(vendor: dict, expired_certs: Optional[list[str]] = None) -> dict:
    """Return {composite, score_breakdown} for one vendor dict.

    expired_certs may be passed in from detection (avoids recompute); if None we
    derive the count from the parsed certs against AS_OF.
    """
    w = config.WEIGHTS
    risk = int(vendor["risk_score"])
    breach = vendor["breach_status"]
    access = vendor["data_access_scope"]

    if expired_certs is None:
        expired_certs = [
            name for name, exp in vendor["certs"]
            if exp is not None and exp < config.AS_OF
        ]
    n_expired = len(expired_certs)

    contract_end = vendor.get("contract_end")
    contract_expired = contract_end is not None and contract_end < config.AS_OF

    # --- raw component points -------------------------------------------------
    breach_pts = config.BREACH_WEIGHT.get(breach, 0)
    access_pts = config.ACCESS_WEIGHT.get(access, 0)
    cert_pts = min(n_expired * config.CERT_PENALTY_PER, config.CERT_PENALTY_CAP)
    contract_pts = config.CONTRACT_PENALTY if (contract_expired and access != "Public_Data") else 0

    # --- normalise each component to a 0-100 contribution, then weight --------
    c_provided = w["provided"] * risk
    c_breach = w["breach"] * (breach_pts / 40 * 100)
    c_access = w["access"] * (access_pts / 25 * 100)
    c_cert = w["cert"] * (cert_pts / config.CERT_PENALTY_CAP * 100 if config.CERT_PENALTY_CAP else 0)
    c_contract = w["contract"] * (contract_pts / config.CONTRACT_PENALTY * 100 if config.CONTRACT_PENALTY else 0)

    composite = round(min(c_provided + c_breach + c_access + c_cert + c_contract, 100), 1)

    breakdown = {
        "provided": {
            "label": "Provided risk score",
            "weight": w["provided"],
            "raw": risk,
            "contribution": round(c_provided, 1),
        },
        "breach": {
            "label": f"Breach status ({breach})",
            "weight": w["breach"],
            "raw": breach_pts,
            "contribution": round(c_breach, 1),
        },
        "access": {
            "label": f"Data access scope ({access})",
            "weight": w["access"],
            "raw": access_pts,
            "contribution": round(c_access, 1),
        },
        "cert": {
            "label": f"Expired certifications ({n_expired})",
            "weight": w["cert"],
            "raw": cert_pts,
            "contribution": round(c_cert, 1),
        },
        "contract": {
            "label": "Contract expired w/ active access" if contract_pts else "Contract status OK",
            "weight": w["contract"],
            "raw": contract_pts,
            "contribution": round(c_contract, 1),
        },
    }

    return {"composite": composite, "score_breakdown": breakdown}


def severity_rank(severity: str) -> int:
    return config.SEVERITY_RANK.get(severity, 0)


if __name__ == "__main__":
    import data_loader
    from detection import classify

    vendors = data_loader.load_vendors()
    rows = []
    for v in vendors:
        det = classify(v)
        sc = composite_score(v, det["expired_certs"])
        rows.append((v["vendor_id"], det["severity"], sc["composite"], v["annual_spend"]))
    rows.sort(key=lambda r: (config.SEVERITY_RANK[r[1]], r[2], r[3]), reverse=True)
    print("Top 10 by (severity, composite, spend):")
    for vid, sev, comp, spend in rows[:10]:
        print(f"  {vid}  {sev:9s}  composite={comp:5.1f}  spend=${spend:,}")
