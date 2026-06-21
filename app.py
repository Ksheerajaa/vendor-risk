"""app.py — Flask dashboard for the PB-6 Vendor Risk system (§10).

Routes:
  /                    portfolio (KPIs, risk register, charts)
  /vendor/<vendor_id>  drill-down (raw fields, rule fired, score breakdown, alerts)
  /report              rendered audit report
  /export/register.csv ranked register CSV download
  /api/data            JSON for the Plotly charts

The register is built once at startup (the dataset is static and AS_OF-pinned);
call /?refresh=1 to rebuild in dev.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date

from flask import (Flask, Response, abort, jsonify, render_template,
                   request, url_for)

import config
import report as report_mod
from pipeline import build_register, summary

app = Flask(__name__)


@app.context_processor
def inject_globals():
    """Make AS_OF available to every template (e.g. the header)."""
    return {"as_of_global": config.AS_OF.isoformat()}


@app.template_filter("pretty")
def pretty(value):
    """Humanise raw enum values for display: 'Customer_PII' -> 'Customer PII'.

    Underlying data/logic keep the canonical underscored values; this is
    display-only (the CSV export stays machine-readable).
    """
    return str(value).replace("_", " ") if value is not None else value

# Build once at startup; cache in module state.
_REGISTER: list[dict] = build_register()
_BY_ID: dict[str, dict] = {r["vendor_id"]: r for r in _REGISTER}
_SUMMARY: dict = summary(_REGISTER)


def _refresh() -> None:
    global _REGISTER, _BY_ID, _SUMMARY
    _REGISTER = build_register()
    _BY_ID = {r["vendor_id"]: r for r in _REGISTER}
    _SUMMARY = summary(_REGISTER)


@app.route("/")
def index():
    if request.args.get("refresh"):
        _refresh()
    facets = {
        "tiers": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        "types": sorted({r["vendor_type"] for r in _REGISTER}),
        "breaches": sorted({r["breach_status"] for r in _REGISTER}),
        "accesses": sorted({r["data_access_scope"] for r in _REGISTER}),
    }
    return render_template(
        "index.html",
        register=_REGISTER,
        summary=_SUMMARY,
        facets=facets,
        severity_color=config.SEVERITY_COLOR,
    )


@app.route("/vendor/<vendor_id>")
def vendor_detail(vendor_id: str):
    row = _BY_ID.get(vendor_id)
    if row is None:
        abort(404)
    # Optional §11 LLM narrative — graceful no-op (None) if no API key/SDK.
    narrative = None
    try:
        from llm_narrative import narrative_for
        narrative = narrative_for(row)
    except Exception:
        narrative = None
    return render_template(
        "vendor_detail.html",
        v=row,
        narrative=narrative,
        severity_color=config.SEVERITY_COLOR,
        weights=config.WEIGHTS,
    )


@app.route("/report")
def report_view():
    ctx = report_mod.build_report_context()
    return render_template("report_page.html", standalone=False, **ctx)


@app.route("/export/register.csv")
def export_register():
    csv_text = report_mod.register_csv(_REGISTER)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=vendor_risk_register.csv"},
    )


def _month_window(n_months):
    months, y, m = [], config.AS_OF.year, config.AS_OF.month
    for _ in range(n_months):
        months.append(f"{y:04d}-{m:02d}")
        m += 1
        if m > 12:
            m, y = 1, y + 1
    labels = []
    for mo in months:
        yy, mm = mo.split("-")
        name = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"][int(mm)-1]
        labels.append(name if mm != "01" else f"{name} '{yy[2:]}")
    return months, labels


def _expiry_timeline(reg, kind, n_months=12):
    """Counts of certs OR contracts expiring per month over an n-month horizon."""
    months, labels = _month_window(n_months)
    idx = {mo: i for i, mo in enumerate(months)}
    counts = [0] * n_months
    if kind == "certs":
        for r in reg:
            for c in r["certs_parsed"]:
                if c["expiry"] and c["expiry"][:7] in idx:
                    counts[idx[c["expiry"][:7]]] += 1
    else:  # contracts
        for r in reg:
            ce = r.get("contract_end")
            if ce and ce[:7] in idx:
                counts[idx[ce[:7]]] += 1
    return {"labels": labels, "values": counts}


def _stack(reg, key, order, colors):
    """Stacked-bar series: x = vendor types, one trace per category in `order`."""
    types = sorted({r["vendor_type"] for r in reg})
    series = []
    for cat in order:
        vals = [sum(1 for r in reg if r["vendor_type"] == t and r[key] == cat) for t in types]
        if any(vals):
            series.append({"name": cat.replace("_", " "), "values": vals, "color": colors[cat]})
    return {"types": [t.replace("_", " ") for t in types], "series": series}


@app.route("/api/data")
def api_data():
    reg = _REGISTER

    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
    breach_order = ["Under_Investigation", "Recent_Breach_12mo", "Historical_Breach", "No_Known_Breach"]

    # stacked bars (two views, toggled client-side)
    stack_severity = _stack(reg, "severity", sev_order, config.SEVERITY_COLOR)
    stack_breach = _stack(reg, "breach_status", breach_order, config.BREACH_COLOR)

    # area chart: cert vs contract expiry over a 12-month alert horizon
    cert_timeline = _expiry_timeline(reg, "certs")
    contract_timeline = _expiry_timeline(reg, "contracts")

    # donut: severity distribution with pct (HTML legend rendered alongside)
    sev_counts = Counter(r["severity"] for r in reg)
    total = len(reg) or 1
    donut = {
        "labels": [s for s in sev_order if sev_counts.get(s)],
    }
    donut["values"] = [sev_counts[s] for s in donut["labels"]]
    donut["colors"] = [config.SEVERITY_COLOR[s] for s in donut["labels"]]
    donut["pct"] = [round(v / total * 100) for v in donut["values"]]
    donut["center"] = str(total)

    # top vendors by composite (HTML horizontal bars)
    top = sorted(reg, key=lambda r: r["composite"], reverse=True)[:7]
    top_vendors = [
        {"name": r["vendor_name"], "id": r["vendor_id"],
         "value": r["composite"], "color": config.SEVERITY_COLOR[r["severity"]]}
        for r in top
    ]

    # avg composite by data-access scope (HTML horizontal bars + bands)
    access_order = ["All_Systems", "Customer_PII", "Financial_Data", "Internal_Data", "Public_Data"]
    by_access = []
    for a in access_order:
        vals = [r["composite"] for r in reg if r["data_access_scope"] == a]
        if not vals:
            continue
        avg = round(sum(vals) / len(vals), 1)
        band = "high" if avg >= 60 else ("mid" if avg >= 40 else "low")
        by_access.append({"label": a.replace("_", " "), "value": avg, "band": band, "n": len(vals)})

    return jsonify({
        "stack_severity": stack_severity,
        "stack_breach": stack_breach,
        "cert_timeline": cert_timeline,
        "contract_timeline": contract_timeline,
        "donut": donut,
        "top_vendors": top_vendors,
        "by_access": by_access,
    })


if __name__ == "__main__":
    print(f"Register: {len(_REGISTER)} vendors | AS_OF {config.AS_OF}")
    app.run(debug=True, port=5000)
