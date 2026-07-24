"""Render a data-driven Security 411 newsletter as email-safe HTML.

The original three-argument ``render`` API remains valid. Optional scan totals
and a deterministic category summary make each edition specific to the latest
uploaded report. All dynamic narrative text is escaped before insertion.
"""

from __future__ import annotations

from datetime import datetime
from html import escape

from category_guidance import get as get_guidance
from scam_classifier import CAT_OTHER

_NAVY = "#1a3a5c"
_GOLD = "#c8a951"
_BG = "#f5f5f5"
_WHITE = "#ffffff"
_DARK = "#222222"
_MUTED = "#555555"
_RED = "#c0392b"
_BORDER = "#dddddd"


def _back_to_upload(home_url: str) -> str:
    """Top navigation bar linking back to the upload page (rendered only if set)."""
    if not home_url:
        return ""
    return (
        f'<div style="background-color:{_NAVY};padding:10px 20px;">'
        f'<a href="{home_url}" style="color:#ffffff;font-size:13px;font-weight:bold;'
        f'text-decoration:none;">&larr; Back to upload page</a></div>'
    )


def render(
    top_category: str,
    category_counts: dict[str, int],
    period_label: str = "",
    total_rows: int | None = None,
    insights: str = "",
    home_url: str = "",
) -> str:
    """Return a complete newsletter customized to one processing run."""
    if not period_label:
        period_label = datetime.now().strftime("%B %Y")

    back_link = _back_to_upload(home_url)

    counts = {str(category): max(0, int(count)) for category, count in category_counts.items()}
    phishing_reports = sum(counts.values())
    scanned_rows = max(phishing_reports, int(total_rows or phishing_reports))
    active = sorted(
        ((category, count) for category, count in counts.items() if count > 0),
        key=lambda item: (-item[1], item[0]),
    )

    named_active = [item for item in active if item[0] != CAT_OTHER]
    other_count = counts.get(CAT_OTHER, 0)
    if top_category not in counts or counts.get(top_category, 0) <= 0:
        top_category = named_active[0][0] if named_active else CAT_OTHER

    # Rank only named threats for the "What Campus Is Seeing" mix. Other/
    # Uncategorized is presented separately in its own section below.
    ranked_for_newsletter = sorted(
        named_active,
        key=lambda item: (item[0] != top_category, -item[1], item[0]),
    )
    top_threats = ranked_for_newsletter[:3]
    top_count = counts.get(top_category, 0)
    top_pct = round(top_count / phishing_reports * 100) if phishing_reports else 0
    guidance = get_guidance(top_category)

    period_html = escape(period_label)
    top_category_html = escape(top_category)
    spot_bullets = _bullet_list(guidance["how_to_spot"][:4])
    do_bullets = _bullet_list(guidance["what_to_do"][:4])
    threat_mix = _threat_mix_rows(top_threats, phishing_reports)
    custom_summary = _custom_summary(top_category, top_count, top_threats, phishing_reports)
    insight_block = _insight_block(insights, custom_summary)
    uncategorized_block = _uncategorized_block(other_count, phishing_reports)

    if phishing_reports:
        report_sentence = (
            f"The latest uploaded report contained <strong>{scanned_rows:,} records</strong>. "
            f"Security 411 identified and categorized <strong>{phishing_reports:,} phishing "
            "messages</strong> for this edition."
        )
        badge = "Threat of the Month"
    else:
        report_sentence = (
            f"The latest uploaded report contained <strong>{scanned_rows:,} records</strong>, "
            "with no rows labelled as phishing. This edition provides general reporting guidance."
        )
        badge = "Monthly Security Review"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Hartnell IT Security Alert – {period_html}</title>
</head>
<body style="margin:0;padding:0;background-color:{_BG};font-family:Arial,Helvetica,sans-serif;">
{back_link}
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{_BG};padding:32px 0;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" border="0" style="background-color:{_WHITE};border-radius:6px;border:1px solid {_BORDER};box-shadow:0 2px 8px rgba(0,0,0,0.08);">
  <tr><td style="background-color:{_NAVY};border-radius:6px 6px 0 0;padding:24px 32px;text-align:center;">
    <p style="margin:0;color:{_GOLD};font-size:11px;letter-spacing:2px;text-transform:uppercase;font-weight:bold;">Hartnell College · Information Technology</p>
    <h1 style="margin:8px 0 0;color:{_WHITE};font-size:22px;font-weight:bold;">IT Security Alert</h1>
    <p style="margin:6px 0 0;color:{_GOLD};font-size:13px;">{period_html}</p>
  </td></tr>
  <tr><td style="background-color:{_RED};padding:12px 32px;text-align:center;">
    <p style="margin:0;color:{_WHITE};font-size:13px;font-weight:bold;letter-spacing:1px;text-transform:uppercase;">{escape(badge)}</p>
  </td></tr>
  <tr><td style="padding:28px 32px 0;">
    <p style="margin:0;color:{_DARK};font-size:16px;line-height:1.6;">Dear Panthers,</p>
    <p style="margin:14px 0 0;color:{_DARK};font-size:15px;line-height:1.7;">{report_sentence}</p>
  </td></tr>
  <tr><td style="padding:20px 32px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="background-color:{_BG};border-left:4px solid {_GOLD};border-radius:0 4px 4px 0;padding:16px 20px;">
        <p style="margin:0;color:{_NAVY};font-size:12px;font-weight:bold;text-transform:uppercase;letter-spacing:0.5px;">Most actionable threat</p>
        <p style="margin:6px 0 0;color:{_NAVY};font-size:18px;font-weight:bold;">{top_category_html}</p>
        <p style="margin:6px 0 0;color:{_MUTED};font-size:13px;">{top_count:,} reports this period ({top_pct}% of categorized phishing)</p>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="padding:0 32px 20px;">
    <h2 style="margin:0 0 10px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">What Campus Is Seeing</h2>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid {_BORDER};border-radius:4px;">{threat_mix}</table>
  </td></tr>
  {uncategorized_block}
  {insight_block}
  <tr><td style="padding:0 32px 16px;">
    <h2 style="margin:0 0 10px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">What Is This Scam?</h2>
    <p style="margin:0;color:{_DARK};font-size:15px;line-height:1.7;">{escape(guidance['pattern'])}</p>
  </td></tr>
  <tr><td style="padding:0 32px;"><hr style="border:none;border-top:1px solid {_BORDER};margin:4px 0 20px;"></td></tr>
  <tr><td style="padding:0 32px 16px;">
    <h2 style="margin:0 0 12px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">How to Spot It</h2>
    {spot_bullets}
  </td></tr>
  <tr><td style="padding:0 32px 16px;">
    <h2 style="margin:0 0 12px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">What To Do</h2>
    {do_bullets}
  </td></tr>
  <tr><td style="padding:0 32px;"><hr style="border:none;border-top:1px solid {_BORDER};margin:4px 0 20px;"></td></tr>
  <tr><td style="padding:0 32px 24px;">
    <h2 style="margin:0 0 10px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">Who Is Typically Targeted?</h2>
    <p style="margin:0;color:{_DARK};font-size:15px;line-height:1.7;">{escape(guidance['who_targeted'])}</p>
  </td></tr>
  <tr><td style="padding:0 32px 28px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="background-color:{_NAVY};border-radius:4px;padding:20px 24px;">
        <p style="margin:0;color:{_GOLD};font-size:14px;font-weight:bold;">Spotted something suspicious?</p>
        <p style="margin:8px 0 0;color:{_WHITE};font-size:14px;line-height:1.6;">Forward it to <a href="mailto:cybersafe@hartnell.edu" style="color:{_GOLD};text-decoration:underline;">cybersafe@hartnell.edu</a>. Your report helps protect the entire Panther community.</p>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background-color:{_BG};border-top:1px solid {_BORDER};border-radius:0 0 6px 6px;padding:16px 32px;text-align:center;">
    <p style="margin:0;color:{_MUTED};font-size:12px;line-height:1.6;">Hartnell College · Information Technology Department<br>411 Central Avenue, Salinas, CA 93901<br><a href="mailto:cybersafe@hartnell.edu" style="color:{_MUTED};">cybersafe@hartnell.edu</a></p>
    <p style="margin:10px 0 0;color:{_MUTED};font-size:11px;">Customized automatically from the latest uploaded phishing report. Review before distribution.</p>
  </td></tr>
</table>
</td></tr>
</table>
</body>
</html>"""


def _uncategorized_block(other_count: int, total: int) -> str:
    """Standalone Other/Uncategorized section for the newsletter, or nothing."""
    if other_count <= 0:
        return ""
    pct = round(other_count / total * 100) if total else 0
    return f'''<tr><td style="padding:0 32px 20px;">
    <h2 style="margin:0 0 10px;color:{_NAVY};font-size:15px;text-transform:uppercase;letter-spacing:0.5px;">Uncategorized Reports</h2>
    <table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="background-color:{_BG};border-left:4px solid {_MUTED};border-radius:0 4px 4px 0;padding:14px 18px;">
        <p style="margin:0 0 6px;color:{_NAVY};font-size:14px;font-weight:bold;">{other_count:,} reports ({pct}%) didn't match a known category.</p>
        <p style="margin:0;color:{_DARK};font-size:14px;line-height:1.6;">These are kept separate from the threat mix above. They are mostly disguised spam and image-only messages built to slip past keyword detection. When something looks off but fits nothing above, report it &mdash; new scams surface here first.</p>
      </td>
    </tr></table>
  </td></tr>'''


def _threat_mix_rows(items: list[tuple[str, int]], total: int) -> str:
    if not items:
        return f'<tr><td style="padding:14px;color:{_MUTED};font-size:14px;">No active phishing categories were detected.</td></tr>'

    rows = []
    for rank, (category, count) in enumerate(items, start=1):
        pct = round(count / total * 100) if total else 0
        background = _WHITE if rank % 2 else "#fafafa"
        rows.append(
            f'<tr style="background-color:{background};">'
            f'<td style="padding:10px 12px;border-bottom:1px solid {_BORDER};color:{_NAVY};font-size:13px;font-weight:bold;">#{rank}</td>'
            f'<td style="padding:10px 12px;border-bottom:1px solid {_BORDER};color:{_DARK};font-size:13px;">{escape(category)}</td>'
            f'<td align="right" style="padding:10px 12px;border-bottom:1px solid {_BORDER};color:{_MUTED};font-size:13px;white-space:nowrap;">{count:,} · {pct}%</td>'
            "</tr>"
        )
    return "".join(rows)


def _custom_summary(
    top_category: str,
    top_count: int,
    top_threats: list[tuple[str, int]],
    total: int,
) -> str:
    if not total:
        return "No phishing rows were detected in this upload. Continue encouraging the community to report suspicious messages for review."

    pct = round(top_count / total * 100) if total else 0
    others = [category for category, count in top_threats if category != top_category and count > 0]
    sentence = f"{top_category} represented {pct}% of categorized phishing in this upload."
    if others:
        sentence += " Other leading themes were " + ", ".join(others) + "."
    sentence += " Prioritize awareness messaging around the most common pattern while monitoring the remaining categories for campaign changes."
    return sentence


def _insight_block(insights: str, fallback: str) -> str:
    narrative = insights.strip() if insights and insights.strip() else fallback
    label = "Automated Campaign Summary"
    safe_narrative = escape(narrative).replace("\n", "<br>")
    return f'''<tr><td style="padding:0 32px 20px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="background-color:#eef4f9;border-radius:4px;padding:16px 18px;">
        <p style="margin:0 0 7px;color:{_NAVY};font-size:12px;font-weight:bold;text-transform:uppercase;letter-spacing:0.5px;">{label}</p>
        <p style="margin:0;color:{_DARK};font-size:14px;line-height:1.7;">{safe_narrative}</p>
      </td>
    </tr></table>
  </td></tr>'''


def _bullet_list(items: list[str]) -> str:
    entries = "\n".join(
        f'<li style="margin-bottom:8px;color:{_DARK};font-size:15px;line-height:1.6;">{escape(item)}</li>'
        for item in items
    )
    return f'<ul style="margin:0;padding-left:20px;list-style-type:disc;">{entries}</ul>'


if __name__ == "__main__":
    sample = {
        "Banking Impersonation": 42,
        "Credential Phishing": 28,
        "Job/Employment": 15,
        "Other/Uncategorized": 7,
    }
    output = render(
        "Banking Impersonation",
        sample,
        "July 2026",
        total_rows=140,
        insights="Refund and credential lures suggest coordinated targeting around financial-aid disbursement.",
    )
    assert "42" in output and "140" in output and "Automated Campaign Summary" in output
    print(f"Newsletter rendered successfully ({len(output):,} characters).")
