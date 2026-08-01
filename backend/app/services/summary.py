"""Daily briefing summary text.

Two implementations behind one function, `generate_summary`:

- Template (active today): a deterministic paragraph built directly from
  real ingested data — no fabrication, no placeholder text. This is what
  runs whenever no Anthropic API key is configured.
- AI (activates automatically once `anthropic_api_key` is set in
  Settings): a genuine Claude API call using the same stats and top
  threats. No other code changes are needed to switch over — the
  scheduler job and API responses are identical either way, aside from
  `is_ai_generated` flipping to True.
"""

from __future__ import annotations

import logging

from app.core.config import get_settings
from app.models.cve import CVE

logger = logging.getLogger(__name__)

_SUMMARY_MODEL = "claude-opus-5"
_SUMMARY_MAX_TOKENS = 400


def generate_summary(
    total_cves: int,
    critical_count: int,
    known_exploited_count: int,
    top_threats: list[CVE],
) -> tuple[str, bool]:
    """Returns (summary_text, is_ai_generated)."""
    settings = get_settings()
    if settings.anthropic_api_key:
        try:
            text = _render_ai_summary(
                total_cves,
                critical_count,
                known_exploited_count,
                top_threats,
                settings.anthropic_api_key,
            )
            return text, True
        except Exception:
            logger.exception("AI summary generation failed; falling back to template")

    return (
        _render_template_summary(total_cves, critical_count, known_exploited_count, top_threats),
        False,
    )


def _render_template_summary(
    total_cves: int,
    critical_count: int,
    known_exploited_count: int,
    top_threats: list[CVE],
) -> str:
    if not top_threats:
        return (
            f"Tracking {total_cves} CVEs, but no risk-scored records are available yet to "
            "highlight a top threat. Check back after the next ingestion run."
        )

    lead = top_threats[0]
    lead_name = f"{lead.vendor or 'an unattributed vendor'} {lead.product or 'product'}".strip()
    kev_note = ", confirmed under active exploitation," if lead.known_exploited else ""
    score_clause = (
        f"a risk score of {lead.risk_score:.0f}/100"
        if lead.risk_score is not None
        else "no risk score yet"
    )

    trailing = ""
    runners_up = [c.id for c in top_threats[1:5]]
    if runners_up:
        trailing = f" It's followed in priority by {', '.join(runners_up)}."

    return (
        f"Tracking {total_cves} CVEs today, with {critical_count} rated critical and "
        f"{known_exploited_count} confirmed under active exploitation via CISA's KEV catalog. "
        f"The highest-priority item is {lead.id} ({lead_name}){kev_note} sitting at {score_clause}."
        f"{trailing}"
    )


def _render_ai_summary(
    total_cves: int,
    critical_count: int,
    known_exploited_count: int,
    top_threats: list[CVE],
    api_key: str,
) -> str:
    import anthropic

    client = anthropic.Anthropic(api_key=api_key)

    threat_lines = "\n".join(
        f"- {c.id}: {c.vendor or 'unknown vendor'} {c.product or ''} "
        f"(risk {c.risk_score:.0f}/100, {'KEV-listed' if c.known_exploited else 'not KEV-listed'})"
        for c in top_threats[:5]
    )
    prompt = (
        "You are writing a daily cyber threat intelligence briefing for a security dashboard. "
        "Using only the data below, write a 2-4 sentence summary of today's threat landscape. "
        "Be factual and concrete — cite specific CVE IDs and numbers from the data. "
        "Do not speculate beyond what is given.\n\n"
        f"Total tracked CVEs: {total_cves}\n"
        f"Critical severity: {critical_count}\n"
        f"Confirmed actively exploited (CISA KEV): {known_exploited_count}\n"
        f"Top threats by risk score:\n{threat_lines or '(none available)'}\n"
    )

    response = client.messages.create(
        model=_SUMMARY_MODEL,
        max_tokens=_SUMMARY_MAX_TOKENS,
        messages=[{"role": "user", "content": prompt}],
    )
    return next(block.text for block in response.content if block.type == "text").strip()
