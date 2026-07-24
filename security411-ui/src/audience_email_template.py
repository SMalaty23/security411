"""
audience_email_template.py
--------------------------
Renders the monthly awareness email for students OR staff/faculty.

The same template function handles both audiences -- the `audience`
parameter switches the greeting, subject, intro copy, and per-category
notes between student-focused and staff-focused content.

Contents of each email
-----------------------
- Greeting and intro paragraph (audience-specific)
- For every active threat category this period (ranked by volume):
    * Category name + count
    * Pattern description
    * How-to-spot bullets (audience-agnostic)
    * What-to-do bullets (audience-agnostic)
    * Audience-specific note (student_note or staff_note from guidance)
- Closing call-to-action: forward to cybersafe@hartnell.edu

Design notes
------------
- Inline CSS throughout for email-client compatibility.
- Same Hartnell navy/gold palette as the newsletter and executive summary.
- Categories with zero reports in the period are omitted.
- Top three categories get expanded treatment; remaining categories are
  shown in a compact summary table to keep the email a reasonable length.

Public API
----------
  render(audience, category_counts, period_label) -> str
      audience: "student" or "staff"
      Returns a complete HTML string.
"""

from __future__ import annotations
from datetime import datetime
from category_guidance import get as get_guidance
from scam_classifier import CAT_OTHER

_NAVY   = "#1a3a5c"
_GOLD   = "#c8a951"
_BG     = "#f5f5f5"
_WHITE  = "#ffffff"
_DARK   = "#222222"
_MUTED  = "#555555"
_BORDER = "#dddddd"
_GREEN  = "#27ae60"

# How many categories get the full expanded treatment vs. compact table
_EXPAND_TOP_N = 3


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
    audience: str,
    category_counts: dict[str, int],
    period_label: str = "",
    home_url: str = "",
) -> str:
    """
    Render the awareness email HTML.

    Parameters
    ----------
    audience : str
        "student" or "staff".  Any other value is treated as "staff".
    category_counts : dict[str, int]
        Active categories and their counts for this period.
    period_label : str
        Human-readable period string, e.g. "July 2025".

    Returns
    -------
    str
        Inline-styled HTML document.
    """
    if not period_label:
        period_label = datetime.now().strftime("%B %Y")

    back_link = _back_to_upload(home_url)

    is_student = audience.lower() == "student"
    note_key   = "student_note" if is_student else "staff_note"

    audience_label = "Students" if is_student else "Staff & Faculty"
    greeting       = "Dear Hartnell Student," if is_student else "Dear Hartnell Colleague,"
    role_desc      = "a student" if is_student else "a staff or faculty member"

    # Sort and filter active categories. Other/Uncategorized is separated out so
    # it doesn't sit among the named threats; it gets its own short section.
    active = {k: v for k, v in category_counts.items() if v > 0}
    other_count = active.pop(CAT_OTHER, 0)
    ranked = sorted(active.items(), key=lambda x: x[1], reverse=True)
    total  = sum(active.values()) + other_count

    expanded  = ranked[:_EXPAND_TOP_N]
    collapsed = ranked[_EXPAND_TOP_N:]

    expanded_html  = _build_expanded_sections(expanded, total, note_key)
    collapsed_html = _build_collapsed_table(collapsed, total) if collapsed else ""
    uncategorized_html = _uncategorized_section(other_count, total)

    generated_at = datetime.now().strftime("%B %d, %Y")

    if is_student:
        intro_body = (
            f"Your fellow Panthers reported <strong>{total:,} suspicious emails</strong> "
            f"to our cybersafe inbox this {period_label}. The IT Security team has reviewed "
            f"them and identified the top threats currently targeting our campus community. "
            f"Here's what you need to know to keep yourself safe."
        )
        closing = (
            "Staying safe online is a team effort. Every report you send helps us "
            "protect the entire Panther community. If something looks suspicious in "
            "your Hartnell inbox, don't hesitate — forward it to "
            "<a href='mailto:cybersafe@hartnell.edu' "
            "style='color:{_NAVY};'>cybersafe@hartnell.edu</a>."
        ).format(_NAVY=_NAVY)
    else:
        intro_body = (
            f"This month, our community forwarded <strong>{total:,} suspicious emails</strong> "
            f"to the cybersafe inbox. After review, the IT Security team has compiled this "
            f"summary of the active threats targeting Hartnell staff and faculty. "
            f"Please read and share with your department."
        )
        closing = (
            "Your vigilance is our first line of defence. If you receive anything suspicious "
            "— even if you're not sure — forward it to "
            "<a href='mailto:cybersafe@hartnell.edu' "
            "style='color:{_NAVY};'>cybersafe@hartnell.edu</a>. "
            "We will investigate and respond."
        ).format(_NAVY=_NAVY)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security 411 – {audience_label} Alert – {period_label}</title>
</head>
<body style="margin:0;padding:0;background-color:{_BG};
             font-family:Arial,Helvetica,sans-serif;color:{_DARK};">
{back_link}
<table width="100%" cellpadding="0" cellspacing="0" border="0"
       style="background-color:{_BG};padding:32px 0;">
<tr><td align="center">

<table width="640" cellpadding="0" cellspacing="0" border="0"
       style="background-color:{_WHITE};border-radius:6px;
              border:1px solid {_BORDER};">

  <!-- Header -->
  <tr>
    <td style="background-color:{_NAVY};border-radius:6px 6px 0 0;
               padding:24px 36px;text-align:center;">
      <p style="margin:0;color:{_GOLD};font-size:11px;letter-spacing:2px;
                text-transform:uppercase;font-weight:bold;">
        Hartnell College · Information Technology
      </p>
      <h1 style="margin:8px 0 4px;color:{_WHITE};font-size:21px;font-weight:bold;">
        Monthly Security Awareness Bulletin
      </h1>
      <p style="margin:4px 0 0;color:{_GOLD};font-size:13px;">
        {audience_label} Edition &nbsp;·&nbsp; {period_label}
      </p>
    </td>
  </tr>

  <!-- Greeting + intro -->
  <tr>
    <td style="padding:28px 36px 20px;">
      <p style="margin:0 0 14px;font-size:16px;color:{_DARK};">{greeting}</p>
      <p style="margin:0;font-size:15px;color:{_DARK};line-height:1.7;">{intro_body}</p>
    </td>
  </tr>

  <!-- Divider -->
  <tr>
    <td style="padding:0 36px 24px;">
      <hr style="border:none;border-top:1px solid {_BORDER};margin:0;">
    </td>
  </tr>

  <!-- Expanded top-N categories -->
  <tr>
    <td style="padding:0 36px;">
      <h2 style="margin:0 0 4px;color:{_NAVY};font-size:15px;font-weight:bold;
                 text-transform:uppercase;letter-spacing:0.5px;">
        Top Threats This Period
      </h2>
      <p style="margin:0 0 20px;color:{_MUTED};font-size:13px;">
        The following threat types were reported most frequently this {period_label}.
      </p>
      {expanded_html}
    </td>
  </tr>

  <!-- Compact remaining categories (if any) -->
  {_collapsed_section_wrapper(collapsed_html)}

  <!-- Uncategorized reports (kept separate from named threats) -->
  {uncategorized_html}

  <!-- Divider -->
  <tr>
    <td style="padding:0 36px 24px;">
      <hr style="border:none;border-top:1px solid {_BORDER};margin:0;">
    </td>
  </tr>

  <!-- Golden rule reminder -->
  <tr>
    <td style="padding:0 36px 24px;">
      <table width="100%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          <td style="background-color:{_NAVY};border-radius:4px;padding:18px 22px;">
            <p style="margin:0;color:{_GOLD};font-size:14px;font-weight:bold;">
              The Golden Rule
            </p>
            <p style="margin:8px 0 0;color:{_WHITE};font-size:14px;line-height:1.7;">
              When in doubt, <strong>don't click</strong>, don't reply, and don't open
              attachments. Forward it to
              <a href="mailto:cybersafe@hartnell.edu"
                 style="color:{_GOLD};text-decoration:underline;">
                cybersafe@hartnell.edu</a> instead.
            </p>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- Closing -->
  <tr>
    <td style="padding:0 36px 28px;">
      <p style="margin:0;font-size:15px;color:{_DARK};line-height:1.7;">{closing}</p>
      <p style="margin:16px 0 0;font-size:15px;color:{_DARK};">
        Stay safe,<br>
        <strong>Hartnell College IT Security Team</strong>
      </p>
    </td>
  </tr>

  <!-- Footer -->
  <tr>
    <td style="background-color:{_BG};border-top:1px solid {_BORDER};
               border-radius:0 0 6px 6px;padding:16px 36px;text-align:center;">
      <p style="margin:0;color:{_MUTED};font-size:12px;line-height:1.6;">
        Hartnell College · Information Technology Department<br>
        411 Central Avenue, Salinas, CA 93901 ·
        <a href="mailto:cybersafe@hartnell.edu"
           style="color:{_MUTED};">cybersafe@hartnell.edu</a>
      </p>
      <p style="margin:10px 0 0;color:{_MUTED};font-size:11px;">
        Generated {generated_at} from community-reported phishing emails.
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

def _build_expanded_sections(
    ranked: list[tuple[str, int]],
    total: int,
    note_key: str,
) -> str:
    blocks = []
    for rank, (cat, count) in enumerate(ranked, start=1):
        guidance = get_guidance(cat)
        pct = round(count / total * 100, 1) if total else 0
        audience_note = guidance.get(note_key, "")

        spot_lis = "\n".join(
            f'<li style="margin-bottom:7px;font-size:14px;color:{_DARK};'
            f'line-height:1.6;">{item}</li>'
            for item in guidance["how_to_spot"]
        )
        do_lis = "\n".join(
            f'<li style="margin-bottom:7px;font-size:14px;color:{_DARK};'
            f'line-height:1.6;">{item}</li>'
            for item in guidance["what_to_do"]
        )
        note_block = (
            f'<div style="margin-top:12px;padding:10px 14px;'
            f'background-color:#fffbf0;border-left:3px solid {_GOLD};'
            f'border-radius:0 3px 3px 0;">'
            f'<p style="margin:0;font-size:13px;color:{_DARK};'
            f'line-height:1.6;"><strong>Note for you:</strong> {audience_note}</p>'
            f'</div>'
        ) if audience_note else ""

        blocks.append(
            f'<div style="margin-bottom:24px;padding:20px;'
            f'background-color:{_BG};border-radius:4px;'
            f'border:1px solid {_BORDER};">'
            f'<div style="display:flex;align-items:baseline;">'
            f'<span style="background-color:{_NAVY};color:{_WHITE};'
            f'font-size:11px;font-weight:bold;padding:2px 8px;'
            f'border-radius:3px;margin-right:10px;">#{rank}</span>'
            f'<h3 style="margin:0;color:{_NAVY};font-size:15px;'
            f'font-weight:bold;display:inline;">{cat}</h3>'
            f'<span style="margin-left:10px;color:{_MUTED};font-size:13px;">'
            f'{count:,} reports ({pct}%)</span>'
            f'</div>'
            f'<p style="margin:10px 0 0;font-size:14px;color:{_DARK};'
            f'line-height:1.7;">{guidance["pattern"]}</p>'

            f'<p style="margin:14px 0 6px;font-size:13px;font-weight:bold;'
            f'color:{_NAVY};text-transform:uppercase;letter-spacing:0.5px;">'
            f'How to spot it</p>'
            f'<ul style="margin:0;padding-left:18px;">{spot_lis}</ul>'

            f'<p style="margin:14px 0 6px;font-size:13px;font-weight:bold;'
            f'color:{_NAVY};text-transform:uppercase;letter-spacing:0.5px;">'
            f'What to do</p>'
            f'<ul style="margin:0;padding-left:18px;">{do_lis}</ul>'

            f'{note_block}'
            f'</div>'
        )
    return "\n".join(blocks)


def _build_collapsed_table(
    ranked: list[tuple[str, int]],
    total: int,
) -> str:
    rows = []
    for cat, count in ranked:
        pct = round(count / total * 100, 1) if total else 0
        rows.append(
            f'<tr style="border-bottom:1px solid {_BORDER};">'
            f'<td style="padding:9px 12px;font-size:13px;color:{_DARK};">{cat}</td>'
            f'<td style="padding:9px 12px;font-size:13px;color:{_DARK};'
            f'text-align:right;">{count:,}</td>'
            f'<td style="padding:9px 12px;font-size:13px;color:{_MUTED};'
            f'text-align:right;">{pct}%</td>'
            f'</tr>'
        )
    return (
        f'<table width="100%" cellpadding="0" cellspacing="0" border="0"'
        f' style="border-collapse:collapse;">'
        f'<tr style="background-color:{_NAVY};">'
        f'<th style="padding:9px 12px;text-align:left;color:{_WHITE};font-size:12px;">CATEGORY</th>'
        f'<th style="padding:9px 12px;text-align:right;color:{_WHITE};font-size:12px;">REPORTS</th>'
        f'<th style="padding:9px 12px;text-align:right;color:{_WHITE};font-size:12px;">%</th>'
        f'</tr>'
        + "\n".join(rows)
        + f'</table>'
    )


def _uncategorized_section(other_count: int, total: int) -> str:
    """Short, audience-neutral block for Other/Uncategorized, or nothing."""
    if other_count <= 0:
        return ""
    pct = round(other_count / total * 100, 1) if total else 0
    lead = f"{other_count:,} reported messages ({pct}%) didn't match a specific scam type this period."
    body = (
        "When a message doesn't look like any of the threats above but still feels off "
        "\u2014 an unexpected link, an odd request, or a sender you don't recognise \u2014 "
        "report it anyway. New scams tend to show up here first."
    )
    return (
        f'<tr><td style="padding:0 36px 24px;">'
        f'<h2 style="margin:0 0 12px;color:{_NAVY};font-size:15px;font-weight:bold;'
        f'text-transform:uppercase;letter-spacing:0.5px;">Uncategorized Reports</h2>'
        f'<table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td style="background-color:{_BG};border-left:4px solid {_MUTED};'
        f'border-radius:0 4px 4px 0;padding:14px 18px;">'
        f'<p style="margin:0 0 6px;color:{_NAVY};font-size:14px;font-weight:bold;">{lead}</p>'
        f'<p style="margin:0;color:{_DARK};font-size:13px;line-height:1.6;">{body}</p>'
        f'</td></tr></table>'
        f'</td></tr>'
    )


def _collapsed_section_wrapper(inner_html: str) -> str:
    if not inner_html:
        return ""
    return (
        f'<tr><td style="padding:0 36px 24px;">'
        f'<h2 style="margin:0 0 12px;color:{_NAVY};font-size:15px;font-weight:bold;'
        f'text-transform:uppercase;letter-spacing:0.5px;">Additional Threats Observed</h2>'
        f'{inner_html}'
        f'</td></tr>'
    )


# ---------------------------------------------------------------------------
# Quick self-test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    from scam_classifier import (
        CAT_GIFT_CARD, CAT_BEC, CAT_CREDENTIAL, CAT_JOB,
        CAT_PACKAGE, CAT_CRYPTO, CAT_OTHER,
    )
    sample = {
        CAT_GIFT_CARD: 42,
        CAT_BEC: 35,
        CAT_CREDENTIAL: 28,
        CAT_JOB: 20,
        CAT_PACKAGE: 11,
        CAT_CRYPTO: 8,
        CAT_OTHER: 5,
    }

    for aud in ("student", "staff"):
        html = render(aud, sample, "July 2025")
        out = f"audience_{aud}_preview.html"
        with open(out, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"Preview written to {out} ({len(html):,} bytes)")
        assert "cybersafe@hartnell.edu" in html
        assert "July 2025" in html

    print("All assertions passed.")
