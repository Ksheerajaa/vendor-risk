"""validate.py — ACCEPTANCE GATE (§8). Run early, run often.

Compares pipeline output against judge_labels/vendor_labels.csv per vendor_id.
Acceptance: is_anomaly = 100%, anomaly_type = 100%, severity >= 99%,
CRITICAL/HIGH recall = 100%.

Never tweak the labels or special-case rows to pass — fix detection.py instead.
"""
from __future__ import annotations

import csv
import sys

import config
import data_loader
from detection import classify


def load_labels(path: str = config.LABELS_CSV) -> dict[str, dict]:
    labels: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            labels[row["record_id"].strip()] = row
    return labels


def main() -> int:
    vendors = data_loader.load_vendors()
    labels = load_labels()

    n = 0
    ok_is = ok_type = ok_sev = 0
    type_mismatches: list[str] = []
    sev_mismatches: list[str] = []

    # CRITICAL/HIGH recall: of vendors whose TRUTH severity is CRITICAL or HIGH,
    # how many did we flag as an anomaly (and get the severity right)?
    crit_high_total = 0
    crit_high_caught = 0

    for v in vendors:
        vid = v["vendor_id"]
        truth = labels.get(vid)
        if truth is None:
            continue
        n += 1
        pred = classify(v)

        truth_is = truth["is_anomaly"].strip().lower() == "true"
        truth_type = truth["anomaly_type"].strip()
        truth_sev = truth["severity"].strip()

        if pred["is_anomaly"] == truth_is:
            ok_is += 1
        if pred["anomaly_type"] == truth_type:
            ok_type += 1
        else:
            type_mismatches.append(
                f"  {vid}: truth={truth_type} -> pred={pred['anomaly_type']}"
            )
        if pred["severity"] == truth_sev:
            ok_sev += 1
        else:
            sev_mismatches.append(
                f"  {vid}: truth={truth_sev} -> pred={pred['severity']} "
                f"({truth_type} / {pred['anomaly_type']})"
            )

        if truth_sev in ("CRITICAL", "HIGH"):
            crit_high_total += 1
            if pred["is_anomaly"] and pred["severity"] == truth_sev:
                crit_high_caught += 1

    pct_is = ok_is / n * 100
    pct_type = ok_type / n * 100
    pct_sev = ok_sev / n * 100
    recall_ch = (crit_high_caught / crit_high_total * 100) if crit_high_total else 100.0

    print("=" * 60)
    print(f"PB-6 VALIDATION GATE  ({n} vendors)")
    print("=" * 60)
    print(f"  is_anomaly   match : {ok_is}/{n}   {pct_is:6.2f}%")
    print(f"  anomaly_type match : {ok_type}/{n}   {pct_type:6.2f}%")
    print(f"  severity     match : {ok_sev}/{n}   {pct_sev:6.2f}%")
    print(f"  CRITICAL+HIGH recall: {crit_high_caught}/{crit_high_total}  {recall_ch:6.2f}%")

    if type_mismatches:
        print("\nanomaly_type mismatches (truth -> pred):")
        print("\n".join(type_mismatches[:50]))
    if sev_mismatches:
        print("\nseverity mismatches:")
        print("\n".join(sev_mismatches[:50]))

    passed = (
        pct_is == 100.0
        and pct_type == 100.0
        and pct_sev >= 99.0
        and recall_ch == 100.0
    )
    print("\n" + ("PASS — acceptance gate met." if passed else "FAIL — fix detection.py."))
    print("=" * 60)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
