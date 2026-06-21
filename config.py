"""PB-6 Vendor Risk Management — single source of truth for all thresholds.

Every tunable lives here so the detection ruleset, scoring model, and alert
windows can be adjusted without touching logic. See README.md for rationale.
"""
from datetime import date

# ---------------------------------------------------------------------------
# AS-OF DATE
# The dataset was generated as-of this date. ALL date comparisons (cert expiry,
# contract expiry, audit staleness) use this, NOT date.today(). This is the
# single most important caveat in the system — using today() breaks validation.
# ---------------------------------------------------------------------------
AS_OF = date(2026, 4, 20)

# ---------------------------------------------------------------------------
# ACCESS-SCOPE SETS (used by detection §4 and scoring §5)
# ---------------------------------------------------------------------------
# Access scopes that escalate a recent breach to CRITICAL.
HIGH_ACCESS = {"Customer_PII", "Financial_Data", "All_Systems"}

# Access scopes that make an EXPIRED cert HIGH rather than MEDIUM.
# NOTE: All_Systems is intentionally NOT in this set (matches ground truth).
CERT_SENSITIVE = {"Customer_PII", "Financial_Data"}

# ---------------------------------------------------------------------------
# RISK-SCORE THRESHOLDS
# ---------------------------------------------------------------------------
HIGH_RISK_SCORE_MIN = 81          # risk_score > 80  -> HIGH_RISK_SCORE
ELEVATED_RISK_MIN, ELEVATED_RISK_MAX = 65, 80   # inclusive band -> ELEVATED

# ---------------------------------------------------------------------------
# ALERT WINDOWS (days, measured against AS_OF)
# ---------------------------------------------------------------------------
CERT_EXPIRY_WARN_DAYS = 60
CONTRACT_EXPIRY_WARN_DAYS = 60
AUDIT_STALE_DAYS = 365

# ---------------------------------------------------------------------------
# COMPOSITE-SCORE WEIGHTS (see scoring.py). Must sum to 1.0.
# ---------------------------------------------------------------------------
WEIGHTS = dict(provided=0.40, breach=0.25, access=0.20, cert=0.10, contract=0.05)

# ---------------------------------------------------------------------------
# SCORING SUB-WEIGHTS (component point values, normalised in scoring.py)
# ---------------------------------------------------------------------------
BREACH_WEIGHT = {
    "No_Known_Breach": 0,
    "Historical_Breach": 10,
    "Recent_Breach_12mo": 30,
    "Under_Investigation": 40,
}
ACCESS_WEIGHT = {
    "Public_Data": 0,
    "Internal_Data": 8,
    "Financial_Data": 18,
    "Customer_PII": 20,
    "All_Systems": 25,
}
CERT_PENALTY_PER = 12       # points per expired cert
CERT_PENALTY_CAP = 24       # max cert penalty
CONTRACT_PENALTY = 15       # if contract expired and access != Public_Data

# ---------------------------------------------------------------------------
# SEVERITY ORDERING (for sort + traffic-light UI)
# ---------------------------------------------------------------------------
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

# Traffic-light colours keyed by severity (used by dashboard + report).
SEVERITY_COLOR = {
    "CRITICAL": "#e0405a",   # red
    "HIGH": "#f59440",       # orange
    "MEDIUM": "#f5c542",     # amber
    "LOW": "#9ccc65",        # yellow-green
    "NONE": "#4cae74",       # green
}

# Breach-status palette (used for the stacked bar's "by breach" view).
BREACH_COLOR = {
    "No_Known_Breach": "#4cae74",
    "Historical_Breach": "#7c9cf0",
    "Recent_Breach_12mo": "#f59440",
    "Under_Investigation": "#e0405a",
}

# ---------------------------------------------------------------------------
# REMEDIATION PLAYBOOK (one entry per anomaly type) — used by report + UI.
# ---------------------------------------------------------------------------
REMEDIATION = {
    "VENDOR_UNDER_INVESTIGATION":
        "Suspend or restrict access pending investigation outcome; require status update from vendor.",
    "BREACHED_VENDOR_HIGH_ACCESS":
        "Initiate breach-response protocol; review data exposure; consider access revocation.",
    "HIGH_RISK_SCORE":
        "Schedule priority re-assessment; require remediation plan before renewal.",
    "RECENTLY_BREACHED_VENDOR":
        "Request breach post-mortem; verify remediation; increase monitoring.",
    "EXPIRED_CERTIFICATION":
        "Request current certification(s); set conditional renewal with deadline.",
    "CONTRACT_EXPIRED_ACTIVE_ACCESS":
        "Verify whether access is still required; revoke orphaned access; renew or offboard.",
    "ELEVATED_RISK_VENDOR":
        "Add to enhanced monitoring; schedule next-cycle review.",
    "LOW_RISK_VENDOR":
        "No action required; standard annual review cycle.",
}

# File paths
import os
_ROOT = os.path.dirname(os.path.abspath(__file__))
VENDOR_CSV = os.path.join(_ROOT, "sample_data", "vendor_registry.csv")
LABELS_CSV = os.path.join(_ROOT, "judge_labels", "vendor_labels.csv")
