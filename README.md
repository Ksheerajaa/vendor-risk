# PB-6 — Third-Party & Vendor Risk Management

A vendor risk management system that ingests a vendor registry, classifies each
vendor's risk into a **tiered risk register** (not a binary pass/fail), produces
a continuous composite score for ranking, surfaces expiry/breach alerts, and
generates audit-ready reports — all behind a filterable Flask dashboard.

> **Detection is validated at 100%** against the judges' ground truth on
> `is_anomaly`, `anomaly_type`, and `severity`, with **100% recall on
> CRITICAL+HIGH** vendors (missing a breached/PII vendor is the worst failure
> for this problem).

---

## Quick start

```bash
cd vendor_risk
python -m pip install -r requirements.txt    # Flask + Jinja2 (Plotly is CDN-loaded)

# 1. Prove the detection ruleset reproduces the judges' labels
python validate.py

# 2. Generate the audit deliverables (CSV + HTML report; PDF if weasyprint present)
python report.py

# 3. Launch the dashboard
python app.py            # -> http://127.0.0.1:5000
```

Every module is independently runnable (`python detection.py`, `python scoring.py`,
`python alerts.py`, `python pipeline.py`) and prints a self-check.

---

## Architecture

```
data_loader.py  load + parse CSV (certs, dates) -> normalised vendor dicts
detection.py    §4 VERIFIED ruleset -> one anomaly_type + severity per vendor
scoring.py      §5 composite 0-100 score + per-component breakdown (ranking)
alerts.py       §6 operational alerts (cert/contract expiry, audit, breach)
pipeline.py     orchestrates the above -> ranked, enriched register + KPIs
validate.py     §8 ACCEPTANCE GATE vs judge_labels/vendor_labels.csv
report.py       §9 ranked-register CSV + audit HTML (PDF fallback)
app.py          §10 Flask dashboard (portfolio, drill-down, report, exports, API)
config.py       single source of truth — ALL thresholds & weights live here
```

The categorical **severity drives the tier**; the continuous **composite score
ranks vendors inside a tier** and drives the dashboard sort. They are
complementary, not redundant.

---

## Detection ruleset (ground truth — `detection.py`)

Each vendor gets **exactly one** `anomaly_type`. Rules are evaluated
**top-to-bottom; first match wins**. Precedence matters — a vendor under
investigation is reported as such even if its certs are also expired.

| # | Condition | Anomaly type | Severity |
|---|-----------|--------------|----------|
| 1 | `breach == Under_Investigation` | `VENDOR_UNDER_INVESTIGATION` | CRITICAL |
| 2 | `breach == Recent_Breach_12mo` AND access ∈ HIGH_ACCESS | `BREACHED_VENDOR_HIGH_ACCESS` | CRITICAL |
| 3 | `risk_score > 80` | `HIGH_RISK_SCORE` | HIGH |
| 4 | `breach == Recent_Breach_12mo` (lower-scope access) | `RECENTLY_BREACHED_VENDOR` | MEDIUM |
| 5 | expired cert(s) present | `EXPIRED_CERTIFICATION` | HIGH if access ∈ CERT_SENSITIVE else MEDIUM |
| 6 | contract expired AND access != Public_Data | `CONTRACT_EXPIRED_ACTIVE_ACCESS` | MEDIUM |
| 7 | `65 <= risk_score <= 80` | `ELEVATED_RISK_VENDOR` | LOW |
| 8 | otherwise | `LOW_RISK_VENDOR` | NONE |

- `HIGH_ACCESS = {Customer_PII, Financial_Data, All_Systems}`
- `CERT_SENSITIVE = {Customer_PII, Financial_Data}` — `All_Systems` is
  **intentionally excluded** (it matches the ground truth; an All_Systems vendor
  with only an expired cert is MEDIUM, not HIGH).
- `is_anomaly = (anomaly_type != "LOW_RISK_VENDOR")`.

Validated output distribution (400 vendors): EXPIRED_CERTIFICATION 138,
HIGH_RISK_SCORE 82, LOW_RISK_VENDOR 78, BREACHED_VENDOR_HIGH_ACCESS 30,
RECENTLY_BREACHED_VENDOR 29, VENDOR_UNDER_INVESTIGATION 22,
ELEVATED_RISK_VENDOR 18, CONTRACT_EXPIRED_ACTIVE_ACCESS 3.

---

## Scoring model (`scoring.py`)

A transparent, explainable composite. Each component is normalised to a 0–100
contribution, weighted, summed, and capped at 100. The per-component
`score_breakdown` is shown in the dashboard drill-down so you can see *why* a
vendor scored what it did.

```
composite = 0.40 * risk_score                       (provided score)
          + 0.25 * (breach_pts / 40   * 100)        (breach status)
          + 0.20 * (access_pts / 25   * 100)        (data access scope)
          + 0.10 * (cert_pts   / 24   * 100)        (expired certs, 12/cert cap 24)
          + 0.05 * (contract_pts / 15 * 100)        (expired contract w/ access)
```

| Component | Weight | Rationale |
|-----------|--------|-----------|
| provided  | 0.40 | The pre-computed score already blends signals; trust it most. |
| breach    | 0.25 | A live/recent breach is the highest-signal event. |
| access    | 0.20 | Blast radius — what's exposed if this vendor fails. |
| cert      | 0.10 | Compliance gap; serious but remediable. |
| contract  | 0.05 | Orphaned-access hygiene; lowest weight. |

Breach points: `{No_Known_Breach:0, Historical:10, Recent_12mo:30, Under_Investigation:40}`.
Access points: `{Public:0, Internal:8, Financial:18, Customer_PII:20, All_Systems:25}`.

**Final register sort:** `(severity_rank desc, composite desc, annual_spend desc)`.

---

## ⚠️ The `AS_OF` caveat (important)

The sample dataset was generated **as-of `2026-04-20`**, not today. *All* date
comparisons (cert expiry, contract expiry, audit staleness, alert windows) use
`config.AS_OF`, **never `date.today()`**. Using today's date breaks the
validation gate. To re-point the system at live data, change one line in
`config.py`.

---

## Alerts (`alerts.py`)

Computed against `AS_OF`:

- **CERT_EXPIRING** — cert expiring within 60 days (one alert per cert).
- **CONTRACT_EXPIRING** — contract ending within 60 days.
- **AUDIT_OVERDUE** — last audit older than 365 days.
- **ACTIVE_BREACH** — `Recent_Breach_12mo` or `Under_Investigation`.

---

## Dashboard (`app.py`)

| Route | Purpose |
|-------|---------|
| `/` | Portfolio: KPI header, traffic-light risk register (sort/filter/search), 5 Plotly charts |
| `/vendor/<id>` | Drill-down: raw fields, which rule fired, score breakdown, alerts, remediation |
| `/report` | Rendered audit report (Print-to-PDF) |
| `/export/register.csv` | Ranked register CSV download |
| `/api/data` | JSON feed for the charts |

Charts: severity-tier donut, vendors-by-type bar, breach-status breakdown,
cert-expiry 12-month timeline, top-20 by composite score.

---

## Audit report (`report.py`)

Generates a ranked-register CSV and an HTML report (printable to PDF) with:
exec summary (counts by tier, % flagged), the CRITICAL & HIGH table with
explanations + recommended remediation per anomaly type, an expiring
certs/contracts table, and a **methodology appendix** that prints the ruleset
and scoring weights verbatim so an auditor can verify the logic. PDF is emitted
via WeasyPrint when available; otherwise the printable HTML is used (browser
Print-to-PDF). Generation takes seconds — well under the 15-minute criterion.

---

## Validation results (`validate.py`)

```
is_anomaly   match : 400/400   100.00%
anomaly_type match : 400/400   100.00%
severity     match : 400/400   100.00%
CRITICAL+HIGH recall: 174/174  100.00%
PASS — acceptance gate met.
```

---

## Optional: LLM narratives (§11)

`llm_narrative.py` (optional) calls `claude-sonnet-4-6` to produce a short
analyst narrative per CRITICAL vendor. Reads `ANTHROPIC_API_KEY` from the env
and **no-ops gracefully if unset**, so the core system never depends on it.
