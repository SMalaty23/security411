"""
executive_summary_template.py
------------------------------
Renders the monthly executive summary for Chelsy Pham (VP of IT) to bring
to cabinet.

Contents
--------
- Period, total reports, total unique categories seen
- Full ranked table: every category seen this period, volume + percentage,
  typical target audience
- Per-category threat narrative (pattern + who_targeted)
- Recommendation section (standard defensive posture)

Design notes
------------
- Inline-styled HTML, suitable for email or saving as a file.
- Uses a professional, data-forward layout: clean table, navy/gold palette
  matching the newsletter (consistent Hartnell branding).
- Intentionally verbose for an executive audience -- the point is that
  Chelsy can hand this to a VP or dean with zero additional context.

Public API
----------
  render(category_counts, period_label, insights="") -> str
      Returns a complete HTML string.
      insights: optional deterministic narrative generated from category counts.
"""

from __future__ import annotations
from datetime import datetime
from html import escape
from category_guidance import get as get_guidance
from scam_classifier import CAT_OTHER

# Colour palette
_NAVY   = "#1a3a5c"
_GOLD   = "#c8a951"
_BG     = "#f5f5f5"
_WHITE  = "#ffffff"
_DARK   = "#222222"
_MUTED  = "#555555"
_BORDER = "#dddddd"
_ROW_ALT = "#f9f9f9"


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
    category_counts: dict[str, int],
    period_label: str = "",
    insights: str = "",
    home_url: str = "",
) -> str:
    """
    Render the executive summary HTML.

    Parameters
    ----------
    category_counts : dict[str, int]
        All categories seen this period mapped to their report count.
        Categories with zero count are omitted from the summary table.
    period_label : str
        Human-readable period, e.g. "July 2025".

    Returns
    -------
    str
        Inline-styled HTML document string.
    """
    if not period_label:
        period_label = datetime.now().strftime("%B %Y")

    back_link = _back_to_upload(home_url)

    # Filter to categories that actually appeared. Other/Uncategorized is pulled
    # out so it never competes with real threats in the ranked table; it gets its
    # own section below. Totals still count every reported message.
    active = {k: v for k, v in category_counts.items() if v > 0}
    other_count = active.pop(CAT_OTHER, 0)
    ranked = sorted(active.items(), key=lambda x: x[1], reverse=True)
    total  = sum(active.values()) + other_count
    n_cats = len(ranked)

    top_cat   = ranked[0][0] if ranked else "N/A"
    top_count = ranked[0][1] if ranked else 0

    table_rows  = _build_table_rows(ranked, total)
    detail_rows = _build_detail_rows(ranked)
    uncategorized_block = _uncategorized_section(other_count, total)

    generated_at = datetime.now().strftime("%B %d, %Y at %I:%M %p")

    insights_block = ""
    if insights:
        safe_insights = escape(insights).replace("\n", "<br>")
        # This block is inserted inside the ranked-summary <td>, so it must be
        # valid cell content rather than sibling <tr> elements.
        insights_block = f"""
      <!-- AI Insights -->
      <table width="100%" cellpadding="0" cellspacing="0" border="0"
             style="margin:0 0 24px;">
        <tr>
          <td style="background-color:{_NAVY};border-radius:4px;padding:20px 24px;">
            <p style="margin:0 0 8px;color:{_GOLD};font-size:12px;font-weight:bold;
                      text-transform:uppercase;letter-spacing:1px;">
              Automated Threat Insight
            </p>
            <p style="margin:0;color:{_WHITE};font-size:14px;line-height:1.8;">
              {safe_insights}
            </p>
            <p style="margin:10px 0 0;color:rgba(255,255,255,0.5);font-size:11px;">
              Generated deterministically from this period's category statistics.
            </p>
          </td>
        </tr>
      </table>
      <hr style="border:none;border-top:1px solid {_BORDER};margin:0 0 24px;">"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security 411 – Executive Summary – {period_label}</title>
</head>
<body style="margin:0;padding:0;background-color:{_BG};
             font-family:Arial,Helvetica,sans-serif;color:{_DARK};">
{back_link}

<table width="100%" cellpadding="0" cellspacing="0" border="0"
       style="background-color:{_BG};padding:32px 0;">
<tr><td align="center">

<table width="700" cellpadding="0" cellspacing="0" border="0"
       style="background-color:{_WHITE};border-radius:6px;
              border:1px solid {_BORDER};">

  <!-- Header -->
  <tr>
    <td colspan="1"
        style="background-color:{_NAVY};border-radius:6px 6px 0 0;
               padding:28px 36px;">
      <p style="margin:0;color:{_GOLD};font-size:11px;letter-spacing:2px;
                text-transform:uppercase;font-weight:bold;">
        Hartnell College · Information Technology
      </p>
      <h1 style="margin:8px 0 4px;color:{_WHITE};font-size:22px;font-weight:bold;">
        Monthly Phishing Threat Summary
      </h1>
      <p style="margin:0;color:{_GOLD};font-size:14px;">
        Reporting Period: {period_label}
      </p>
    </td>
  </tr>

  <!-- Prepared for -->
  <tr>
    <td style="padding:20px 36px 0;">
      <p style="margin:0;color:{_MUTED};font-size:13px;">
        <strong>Prepared for:</strong> Chelsy Pham, VP of Information Technology
        &nbsp;|&nbsp;
        <strong>Generated:</strong> {generated_at}
      </p>
    </td>
  </tr>

  <!-- KPI row -->
  <tr>
    <td style="padding:20px 36px;">
      <table width="100%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          {_kpi_cell("Total Reports", f"{total:,}", _NAVY)}
          <td width="16"></td>
          {_kpi_cell("Categories Active", str(n_cats), _NAVY)}
          <td width="16"></td>
          {_kpi_cell("Top Threat", top_cat, _NAVY, subtitle=f"{top_count:,} reports")}
        </tr>
      </table>
    </td>
  </tr>

  <!-- Section: Ranked Summary Table -->
  <tr>
    <td style="padding:0 36px 24px;">
      {insights_block}
      <h2 style="margin:0 0 14px;color:{_NAVY};font-size:15px;font-weight:bold;
                 text-transform:uppercase;letter-spacing:0.5px;">
        Threat Categories — Ranked by Volume
      </h2>
      <table width="100%" cellpadding="0" cellspacing="0" border="0"
             style="border-collapse:collapse;">
        <!-- Table header -->
        <tr style="background-color:{_NAVY};">
          <th style="padding:10px 14px;text-align:left;color:{_WHITE};
                     font-size:12px;font-weight:bold;letter-spacing:0.5px;
                     border-radius:4px 0 0 0;">RANK</th>
          <th style="padding:10px 14px;text-align:left;color:{_WHITE};
                     font-size:12px;font-weight:bold;letter-spacing:0.5px;">
            THREAT CATEGORY</th>
          <th style="padding:10px 14px;text-align:right;color:{_WHITE};
                     font-size:12px;font-weight:bold;letter-spacing:0.5px;">
            REPORTS</th>
          <th style="padding:10px 14px;text-align:right;color:{_WHITE};
                     font-size:12px;font-weight:bold;letter-spacing:0.5px;">
            % OF TOTAL</th>
          <th style="padding:10px 14px;text-align:left;color:{_WHITE};
                     font-size:12px;font-weight:bold;letter-spacing:0.5px;
                     border-radius:0 4px 0 0;">PRIMARY TARGETS</th>
        </tr>
        {table_rows}
      </table>
    </td>
  </tr>

  <!-- Section: Uncategorized (kept separate from ranked threats) -->
  {uncategorized_block}

  <!-- Divider -->
  <tr>
    <td style="padding:0 36px;">
      <hr style="border:none;border-top:1px solid {_BORDER};margin:0 0 24px;">
    </td>
  </tr>

  <!-- Section: Per-category detail -->
  <tr>
    <td style="padding:0 36px 24px;">
      <h2 style="margin:0 0 6px;color:{_NAVY};font-size:15px;font-weight:bold;
                 text-transform:uppercase;letter-spacing:0.5px;">
        Threat Narratives
      </h2>
      <p style="margin:0 0 18px;color:{_MUTED};font-size:13px;">
        Detailed description and target profile for each active category this period.
      </p>
      {detail_rows}
    </td>
  </tr>

  <!-- Section: Recommendations -->
  <tr>
    <td style="padding:0 36px 28px;">
      <h2 style="margin:0 0 14px;color:{_NAVY};font-size:15px;font-weight:bold;
                 text-transform:uppercase;letter-spacing:0.5px;">
        Standing Recommendations
      </h2>
      <table width="100%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          <td style="background-color:{_BG};border-radius:4px;
                     border-left:4px solid {_GOLD};padding:16px 20px;">
            <ul style="margin:0;padding-left:18px;color:{_DARK};
                       font-size:14px;line-height:1.8;">
              <li>Continue mandatory phishing awareness training for all staff annually.</li>
              <li>Enforce multi-factor authentication (MFA) on O365 / Google Workspace for all accounts.</li>
              <li>Promote <a href="mailto:cybersafe@hartnell.edu"
                             style="color:{_NAVY};">cybersafe@hartnell.edu</a>
                  reporting in every college-wide communication.</li>
              <li>Review and tighten email gateway filtering rules quarterly.</li>
              <li>Conduct targeted training for departments with the highest exposure
                  (Finance, HR, Admissions) given the BEC and Invoice Fraud risk profile.</li>
              <li>Alert students around financial aid disbursement windows — credential phishing
                  and banking impersonation volumes historically spike at these times.</li>
            </ul>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- Footer -->
  <tr>
    <td style="background-color:{_BG};border-top:1px solid {_BORDER};
               border-radius:0 0 6px 6px;padding:16px 36px;text-align:center;">
      <p style="margin:0;color:{_MUTED};font-size:12px;line-height:1.6;">
        Hartnell College · Information Technology · Security 411 Monthly Report<br>
        Data sourced from community-reported emails forwarded to
        <a href="mailto:cybersafe@hartnell.edu"
           style="color:{_MUTED};">cybersafe@hartnell.edu</a>
      </p>
    </td>
  </tr>

</table>
</td></tr>
</table>

</body>
</html>"""

    return html


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _kpi_cell(label: str, value: str, color: str, subtitle: str = "") -> str:
    sub = (
        f'<p style="margin:4px 0 0;color:#ffffff99;font-size:12px;">{subtitle}</p>'
        if subtitle else ""
    )
    return (
        f'<td style="background-color:{color};border-radius:4px;padding:16px 20px;'
        f'text-align:center;vertical-align:top;">'
        f'<p style="margin:0;color:{_GOLD};font-size:11px;font-weight:bold;'
        f'letter-spacing:1px;text-transform:uppercase;">{label}</p>'
        f'<p style="margin:6px 0 0;color:{_WHITE};font-size:20px;font-weight:bold;">'
        f'{value}</p>{sub}</td>'
    )


def _uncategorized_section(other_count: int, total: int) -> str:
    """Render the standalone Other/Uncategorized block, or nothing if empty."""
    if other_count <= 0:
        return ""
    pct = round(other_count / total * 100, 1) if total else 0
    return (
        f'<tr><td style="padding:0 36px 24px;">'
        f'<h2 style="margin:0 0 14px;color:{_NAVY};font-size:15px;font-weight:bold;'
        f'text-transform:uppercase;letter-spacing:0.5px;">Uncategorized Reports</h2>'
        f'<table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td style="background-color:{_BG};border-left:4px solid {_MUTED};'
        f'border-radius:0 4px 4px 0;padding:16px 20px;">'
        f'<p style="margin:0 0 8px;color:{_NAVY};font-size:14px;font-weight:bold;">'
        f'{other_count:,} reports ({pct}% of all reports) did not match a known threat category.</p>'
        f'<p style="margin:0;color:{_DARK};font-size:13px;line-height:1.6;">'
        f'These are kept separate from the ranked threats above. They typically include '
        f'deliberately disguised spam (words broken up with spaces or symbols) and image-only '
        f'messages built to evade keyword detection. Review a sample periodically to spot new '
        f'patterns worth adding to the classifier.</p>'
        f'</td></tr></table>'
        f'</td></tr>'
    )


def _build_table_rows(ranked: list[tuple[str, int]], total: int) -> str:
    rows = []
    for i, (cat, count) in enumerate(ranked):
        guidance = get_guidance(cat)
        # Shorten who_targeted to ~80 chars for the table cell
        who = guidance["who_targeted"]
        who_short = (who[:77] + "...") if len(who) > 80 else who
        pct = round(count / total * 100, 1) if total else 0
        bg = _WHITE if i % 2 == 0 else _ROW_ALT
        rows.append(
            f'<tr style="background-color:{bg};">'
            f'<td style="padding:10px 14px;font-size:13px;font-weight:bold;'
            f'color:{_NAVY};border-bottom:1px solid {_BORDER};">#{i+1}</td>'
            f'<td style="padding:10px 14px;font-size:13px;color:{_DARK};'
            f'border-bottom:1px solid {_BORDER};">{cat}</td>'
            f'<td style="padding:10px 14px;font-size:13px;color:{_DARK};'
            f'text-align:right;border-bottom:1px solid {_BORDER};">'
            f'<strong>{count:,}</strong></td>'
            f'<td style="padding:10px 14px;font-size:13px;color:{_MUTED};'
            f'text-align:right;border-bottom:1px solid {_BORDER};">{pct}%</td>'
            f'<td style="padding:10px 14px;font-size:12px;color:{_MUTED};'
            f'border-bottom:1px solid {_BORDER};">{who_short}</td>'
            f'</tr>'
        )
    return "\n".join(rows)


def _build_detail_rows(ranked: list[tuple[str, int]]) -> str:
    blocks = []
    for cat, count in ranked:
        guidance = get_guidance(cat)
        blocks.append(
            f'<div style="margin-bottom:20px;padding:16px 20px;'
            f'background-color:{_BG};border-radius:4px;'
            f'border-left:4px solid {_NAVY};">'
            f'<p style="margin:0;font-size:14px;font-weight:bold;color:{_NAVY};">'
            f'{cat} <span style="font-weight:normal;color:{_MUTED};">'
            f'({count:,} reports)</span></p>'
            f'<p style="margin:8px 0 4px;font-size:13px;color:{_DARK};'
            f'line-height:1.6;">{guidance["pattern"]}</p>'
            f'<p style="margin:8px 0 0;font-size:12px;color:{_MUTED};">'
            f'<strong>Typically targeted:</strong> {guidance["who_targeted"]}</p>'
            f'</div>'
        )
    return "\n".join(blocks)


# ---------------------------------------------------------------------------
# Quick self-test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    from scam_classifier import CAT_BEC, CAT_GIFT_CARD, CAT_CREDENTIAL, CAT_JOB, CAT_OTHER
    sample = {
        CAT_BEC: 55,
        CAT_GIFT_CARD: 42,
        CAT_CREDENTIAL: 38,
        CAT_JOB: 21,
        CAT_OTHER: 9,
    }
    html = render(sample, "July 2025")
    out = "exec_summary_preview.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Preview written to {out} ({len(html):,} bytes)")
    assert "Chelsy Pham" in html
    assert "July 2025" in html
    assert "Executive/CEO" in html
    print("All assertions passed.")
