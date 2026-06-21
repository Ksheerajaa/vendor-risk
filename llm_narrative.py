"""llm_narrative.py — OPTIONAL analyst narratives for CRITICAL vendors (§11).

For a CRITICAL vendor, produce a 3-4 sentence narrative (evidence -> likely risk
-> recommended action) via the Anthropic API. Reads ANTHROPIC_API_KEY from the
environment and NO-OPS gracefully if unset, so the core system never depends on
it. Results are cached to disk to avoid repeat calls.

Usage:
    from llm_narrative import narrative_for
    text = narrative_for(vendor_row)   # -> str or None
"""
from __future__ import annotations

import json
import os
import hashlib

MODEL = "claude-sonnet-4-6"
_ROOT = os.path.dirname(os.path.abspath(__file__))
_CACHE_PATH = os.path.join(_ROOT, ".narrative_cache.json")

_cache: dict | None = None


def _load_cache() -> dict:
    global _cache
    if _cache is None:
        try:
            with open(_CACHE_PATH, encoding="utf-8") as fh:
                _cache = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError):
            _cache = {}
    return _cache


def _save_cache() -> None:
    if _cache is not None:
        with open(_CACHE_PATH, "w", encoding="utf-8") as fh:
            json.dump(_cache, fh, indent=2)


def _cache_key(row: dict) -> str:
    """Stable key from the risk-relevant fields (re-generates if they change)."""
    sig = "|".join(str(row.get(k)) for k in (
        "vendor_id", "anomaly_type", "severity", "composite",
        "breach_status", "data_access_scope", "explanation",
    ))
    return hashlib.sha256(sig.encode()).hexdigest()[:16]


def _build_prompt(row: dict) -> str:
    return (
        "You are a third-party risk analyst. In 3-4 sentences, write a concise "
        "narrative for this vendor following the structure: evidence -> likely "
        "risk -> recommended action. Be specific and avoid hedging.\n\n"
        f"Vendor: {row['vendor_name']} ({row['vendor_id']})\n"
        f"Type: {row['vendor_type']}\n"
        f"Data access: {row['data_access_scope']}\n"
        f"Breach status: {row['breach_status']}\n"
        f"Provided risk score: {row['risk_score']}/100\n"
        f"Composite score: {row['composite']}/100\n"
        f"Detected issue: {row['anomaly_type']} ({row['severity']})\n"
        f"Explanation: {row['explanation']}\n"
        f"Expired certs: {', '.join(row.get('expired_certs') or []) or 'none'}\n"
    )


def narrative_for(row: dict, force: bool = False) -> str | None:
    """Return a cached/generated narrative, or None if LLM is unavailable.

    Only CRITICAL vendors are processed (per §11). Returns None silently if the
    API key is unset or the anthropic SDK is not installed.
    """
    if row.get("severity") != "CRITICAL":
        return None

    cache = _load_cache()
    key = _cache_key(row)
    if not force and key in cache:
        return cache[key]

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return None

    try:
        import anthropic  # type: ignore
    except ImportError:
        return None

    try:
        client = anthropic.Anthropic(api_key=api_key)
        resp = client.messages.create(
            model=MODEL,
            max_tokens=300,
            messages=[{"role": "user", "content": _build_prompt(row)}],
        )
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        ).strip()
    except Exception:
        return None

    cache[key] = text
    _save_cache()
    return text


if __name__ == "__main__":
    from pipeline import build_register

    reg = build_register()
    crit = [r for r in reg if r["severity"] == "CRITICAL"]
    print(f"{len(crit)} CRITICAL vendors.")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY not set — narratives disabled (graceful no-op).")
    else:
        n = narrative_for(crit[0])
        print(f"\n{crit[0]['vendor_id']} narrative:\n{n}")
