"""report.py — audit deliverable (§9).

Produces:
  (a) a ranked-register CSV export
  (b) an audit HTML report (printable to PDF; weasyprint used if installed,
      otherwise a clean printable HTML is emitted with print CSS).

The report includes: exec summary, CRITICAL & HIGH table with explanations +
remediation, expiring certs/contracts table, and a methodology appendix that
prints the §4 ruleset and §5 weights so an auditor can see the logic.
"""
from __future__ import annotations

import csv
import io
import os
from datetime import date

import config
from pipeline import build_register, summary

_ROOT = os.path.dirname(os.path.abspath(__file__))

REGISTER_COLUMNS = [
    "vendor_id", "vendor_name", "vendor_type", "data_access_scope",
    "severity", "anomaly_type", "composite", "risk_score", "breach_status",
    "annual_spend", "contract_end", "last_audit", "expired_certs",
    "explanation", "remediation",
]


def register_csv(register: list[dict] | None = None) -> str:
    """Return the ranked register as a CSV string."""
    register = register or build_register()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(REGISTER_COLUMNS)
    for r in register:
        w.writerow([
            r["vendor_id"], r["vendor_name"], r["vendor_type"], r["data_access_scope"],
            r["severity"], r["anomaly_type"], r["composite"], r["risk_score"],
            r["breach_status"], r["annual_spend"], r["contract_end"], r["last_audit"],
            "; ".join(r["expired_certs"]), r["explanation"], r["remediation"],
        ])
    return buf.getvalue()


def export_register_csv(path: str | None = None, register: list[dict] | None = None) -> str:
    path = path or os.path.join(_ROOT, "vendor_risk_register.csv")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        fh.write(register_csv(register))
    return path


# --- Methodology text (printed verbatim in the report appendix) -------------
RULESET_TEXT = """\
Detection ruleset (evaluated top-to-bottom; first match wins):
 1. breach == Under_Investigation                         -> VENDOR_UNDER_INVESTIGATION (CRITICAL)
 2. breach == Recent_Breach_12mo AND access in HIGH_ACCESS -> BREACHED_VENDOR_HIGH_ACCESS (CRITICAL)
 3. risk_score > 80                                        -> HIGH_RISK_SCORE (HIGH)
 4. breach == Recent_Breach_12mo (lower-scope access)      -> RECENTLY_BREACHED_VENDOR (MEDIUM)
 5. expired certifications present                         -> EXPIRED_CERTIFICATION
                                                              (HIGH if access in {Customer_PII, Financial_Data} else MEDIUM)
 6. contract expired AND access != Public_Data            -> CONTRACT_EXPIRED_ACTIVE_ACCESS (MEDIUM)
 7. 65 <= risk_score <= 80                                 -> ELEVATED_RISK_VENDOR (LOW)
 8. otherwise                                              -> LOW_RISK_VENDOR (NONE)

HIGH_ACCESS      = {Customer_PII, Financial_Data, All_Systems}
CERT_SENSITIVE   = {Customer_PII, Financial_Data}   (All_Systems intentionally excluded)
All date comparisons are made against AS_OF = %s (not today's date).""" % config.AS_OF.isoformat()


def methodology() -> dict:
    """Structured methodology block for the report template."""
    return {
        "as_of": config.AS_OF.isoformat(),
        "ruleset_text": RULESET_TEXT,
        "weights": config.WEIGHTS,
        "breach_weight": config.BREACH_WEIGHT,
        "access_weight": config.ACCESS_WEIGHT,
        "cert_penalty_per": config.CERT_PENALTY_PER,
        "cert_penalty_cap": config.CERT_PENALTY_CAP,
        "contract_penalty": config.CONTRACT_PENALTY,
        "remediation": config.REMEDIATION,
    }


def build_report_context() -> dict:
    """Everything the report template needs."""
    register = build_register()
    s = summary(register)
    crit_high = [r for r in register if r["severity"] in ("CRITICAL", "HIGH")]
    # Alerts are already attached to each enriched register row by the pipeline.
    expiring = [
        a for r in register for a in r["alerts"]
        if a["alert_type"] in ("CERT_EXPIRING", "CONTRACT_EXPIRING")
    ]
    expiring.sort(key=lambda a: (-config.SEVERITY_RANK.get(a["severity"], 0), a["due_in_days"]))
    return {
        "generated": date.today().isoformat(),
        "as_of": config.AS_OF.isoformat(),
        "summary": s,
        "register": register,
        "crit_high": crit_high,
        "expiring": expiring,
        "methodology": methodology(),
        "severity_color": config.SEVERITY_COLOR,
    }


def render_report_html() -> str:
    """Render the audit report to a standalone HTML string via Jinja2."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(
        loader=FileSystemLoader(os.path.join(_ROOT, "templates")),
        autoescape=select_autoescape(["html"]),
    )
    # mirror the Flask app's display filter so the shared body renders here too
    env.filters["pretty"] = lambda v: str(v).replace("_", " ") if v is not None else v
    tmpl = env.get_template("report.html")
    return tmpl.render(standalone=True, **build_report_context())


def export_report(html_path: str | None = None, pdf_path: str | None = None) -> dict:
    """Write the HTML report and, if weasyprint is available, a PDF too."""
    html_path = html_path or os.path.join(_ROOT, "vendor_risk_report.html")
    html = render_report_html()
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    result = {"html": html_path, "pdf": None}
    pdf_path = pdf_path or os.path.join(_ROOT, "vendor_risk_report.pdf")
    try:
        from weasyprint import HTML  # type: ignore
        HTML(string=html, base_url=_ROOT).write_pdf(pdf_path)
        result["pdf"] = pdf_path
    except Exception as exc:  # weasyprint not installed / GTK missing on Windows
        result["pdf_error"] = (
            f"PDF skipped ({type(exc).__name__}); printable HTML emitted instead. "
            f"Use the browser's Print-to-PDF on {os.path.basename(html_path)}."
        )
    return result


if __name__ == "__main__":
    csv_path = export_register_csv()
    print(f"Wrote register CSV -> {csv_path}")
    res = export_report()
    print(f"Wrote HTML report  -> {res['html']}")
    if res["pdf"]:
        print(f"Wrote PDF report   -> {res['pdf']}")
    else:
        print(res.get("pdf_error", "PDF not generated."))
