"""
lambda_function.py
------------------
AWS Lambda handler for Security 411.

Pipeline
--------
1. fetch_reported_emails()  -- read the triggering CSV/JSONL object
2. filter to PHISHING rows
3. classify_batch()         -- local rule-based classification (24 categories)
4. generate_insights()      -- deterministic narrative from category statistics
5. render outputs           -- 4 HTML drafts + stats CSV + completion manifest
6. write immutable run artifacts to DraftsBucket
7. clear the processed source object

The runtime has no external model dependency: categorization and narrative
summaries are generated locally from maintained rules and category counts.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
from collections import Counter
from datetime import datetime
from itertools import chain
from urllib.parse import unquote_plus

import boto3

from scam_classifier import classify_batch, ALL_CATEGORIES, CAT_OTHER
from executive_summary_template import render as render_executive_summary
from audience_email_template import render as render_audience_email
from newsletter_template import render as render_newsletter

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SOURCE_BUCKET = os.environ.get("SOURCE_BUCKET", "")
DRAFTS_BUCKET = os.environ.get("DRAFTS_BUCKET", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
WEBSITE_URL = os.environ.get("WEBSITE_URL", "").strip()

PHISHING_LABELS = {"phishing", "spam", "1", "true", "yes"}

KEY_EXEC_SUMMARY = "drafts/executive-summary.html"
KEY_STUDENT_EMAIL = "drafts/student-email.html"
KEY_STAFF_EMAIL = "drafts/staff-email.html"
KEY_NEWSLETTER = "drafts/newsletter.html"
KEY_STATS_CSV = "quicksight-data/category-stats.csv"
KEY_RUN_MANIFEST = "runs/latest.json"

MAX_INPUT_ROWS = max(1, int(os.environ.get("MAX_INPUT_ROWS", "50000")))
MAX_INPUT_BYTES = max(1024, int(os.environ.get("MAX_INPUT_BYTES", str(100 * 1024 * 1024))))


def resolve_home_url() -> str:
    """URL of the upload page, for the 'Back to upload' link in the drafts.

    Prefers an explicit WEBSITE_URL env var; otherwise derives it from the
    drafts bucket name (security411-drafts-... -> security411-web-...), matching
    the project's bucket naming. Returns "" if it cannot be determined, in which
    case the templates simply omit the link.
    """
    if WEBSITE_URL:
        return WEBSITE_URL.rstrip("/")
    if DRAFTS_BUCKET and "-drafts-" in DRAFTS_BUCKET:
        web_bucket = DRAFTS_BUCKET.replace("-drafts-", "-web-", 1)
        return f"http://{web_bucket}.s3-website-{AWS_REGION}.amazonaws.com"
    return ""


# ---------------------------------------------------------------------------
# Run identity and event scoping
# ---------------------------------------------------------------------------

def source_keys_from_event(event: dict | None) -> list[str]:
    """Return unique SourceBucket keys from an S3 notification event."""
    keys: list[str] = []
    for record in (event or {}).get("Records", []):
        if not str(record.get("eventSource", "")).startswith("aws:s3"):
            continue
        bucket = record.get("s3", {}).get("bucket", {}).get("name")
        encoded_key = record.get("s3", {}).get("object", {}).get("key")
        if bucket == SOURCE_BUCKET and encoded_key:
            key = unquote_plus(str(encoded_key))
            if key not in keys:
                keys.append(key)
    return keys


def derive_run_id(keys: list[str], context) -> str:
    """Derive the browser-visible run ID and reject mixed website uploads."""
    upload_ids = {
        "-".join(key.split("-", 2)[:2])
        for key in keys
        if key.startswith("upload-") and len(key.split("-", 2)) >= 2
    }
    if len(upload_ids) > 1:
        raise ValueError("A Lambda invocation cannot combine multiple upload IDs.")
    if upload_ids:
        return next(iter(upload_ids))

    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
    request_id = str(getattr(context, "aws_request_id", "manual"))[:12]
    safe_request_id = "".join(ch for ch in request_id if ch.isalnum() or ch == "-") or "manual"
    return f"run-{timestamp}-{safe_request_id}"


# ---------------------------------------------------------------------------
# Lambda entry point
# ---------------------------------------------------------------------------

def lambda_handler(event, context):
    logger.info("Security 411 triggered. Event: %s", json.dumps(event, default=str))

    if not SOURCE_BUCKET or not DRAFTS_BUCKET:
        raise EnvironmentError("SOURCE_BUCKET and DRAFTS_BUCKET must be set.")

    s3 = boto3.client("s3")

    # S3 events normally contain exactly one uploaded object. Processing only
    # those keys prevents concurrent invocations from combining user uploads.
    event_keys = source_keys_from_event(event)
    texts, keys, total_rows = fetch_reported_emails(
        s3,
        SOURCE_BUCKET,
        object_keys=event_keys or None,
    )
    if not keys:
        raise ValueError("No readable CSV or JSONL source objects were found.")

    run_id = derive_run_id(keys, context)
    run_prefix = f"runs/{run_id}"
    logger.info(
        "Run %s fetched %d PHISHING rows (%d total) from %d object(s).",
        run_id, len(texts), total_rows, len(keys),
    )

    if not texts:
        logger.warning("No PHISHING rows found. Writing empty-state drafts.")
        category_counts = {category: 0 for category in ALL_CATEGORIES}
    else:
        labels = classify_batch(texts)
        other_count = labels.count(CAT_OTHER)
        logger.info("Rule-based classification: %d Other out of %d rows.", other_count, len(labels))

        category_counts = Counter(labels)
        for category in ALL_CATEGORIES:
            category_counts.setdefault(category, 0)

    category_counts = dict(category_counts)
    insights = generate_insights(category_counts, total_rows, len(texts))
    logger.info("Category counts: %s", category_counts)

    period_label = datetime.utcnow().strftime("%B %Y")
    active_named = {
        category: count
        for category, count in category_counts.items()
        if count > 0 and category != CAT_OTHER
    }
    active_all = {category: count for category, count in category_counts.items() if count > 0}
    top_category = (
        max(active_named, key=active_named.get)
        if active_named
        else (max(active_all, key=active_all.get) if active_all else CAT_OTHER)
    )

    home_url = resolve_home_url()
    exec_html = render_executive_summary(category_counts, period_label, insights=insights, home_url=home_url)
    student_html = render_audience_email("student", category_counts, period_label, home_url=home_url)
    staff_html = render_audience_email("staff", category_counts, period_label, home_url=home_url)
    newsletter = render_newsletter(
        top_category,
        category_counts,
        period_label,
        total_rows=total_rows,
        insights=insights,
        home_url=home_url,
    )
    stats_csv = render_stats_csv(category_counts, period_label)

    artifact_keys = {
        "executive_summary": f"{run_prefix}/executive-summary.html",
        "student_email": f"{run_prefix}/student-email.html",
        "staff_email": f"{run_prefix}/staff-email.html",
        "newsletter": f"{run_prefix}/newsletter.html",
        "stats": f"{run_prefix}/category-stats.csv",
    }
    outputs = {
        artifact_keys["executive_summary"]: ("text/html", exec_html),
        artifact_keys["student_email"]: ("text/html", student_html),
        artifact_keys["staff_email"]: ("text/html", staff_html),
        artifact_keys["newsletter"]: ("text/html", newsletter),
        artifact_keys["stats"]: ("text/csv", stats_csv),
    }
    for output_key, (content_type, body) in outputs.items():
        write_output(
            s3, DRAFTS_BUCKET, output_key, body, content_type,
            cache_control="public,max-age=31536000,immutable",
        )
        logger.info("Wrote s3://%s/%s", DRAFTS_BUCKET, output_key)

    completed_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    manifest = {
        "schema_version": 2,
        "run_id": run_id,
        "completed_at": completed_at,
        "period": period_label,
        "phishing_rows_processed": len(texts),
        "total_rows_scanned": total_rows,
        "top_category": top_category,
        "insight_source": "deterministic-rules",
        "drafts": {
            "executive_summary": artifact_keys["executive_summary"],
            "student_email": artifact_keys["student_email"],
            "staff_email": artifact_keys["staff_email"],
            "newsletter": artifact_keys["newsletter"],
        },
        "stats": artifact_keys["stats"],
    }
    manifest_body = json.dumps(manifest, ensure_ascii=False)
    run_manifest_key = f"{run_prefix}/manifest.json"
    # The immutable per-run manifest is the exact browser completion signal.
    write_output(
        s3, DRAFTS_BUCKET, run_manifest_key, manifest_body, "application/json",
        cache_control="no-store",
    )
    # latest.json is only a dashboard pointer; all listed artifacts are immutable.
    write_output(
        s3, DRAFTS_BUCKET, KEY_RUN_MANIFEST, manifest_body, "application/json",
        cache_control="no-store",
    )
    logger.info("Published run manifest s3://%s/%s", DRAFTS_BUCKET, run_manifest_key)

    clear_source_bucket(s3, SOURCE_BUCKET, keys)

    summary = {
        **manifest,
        "category_counts": category_counts,
        "outputs_written": [*outputs.keys(), run_manifest_key, KEY_RUN_MANIFEST],
    }
    logger.info("Done. %s", json.dumps(summary, default=str))
    return {"statusCode": 200, "body": json.dumps(summary)}


# ---------------------------------------------------------------------------
# Deterministic narrative insight
# ---------------------------------------------------------------------------

def generate_insights(
    category_counts: dict[str, int],
    total_rows: int,
    phishing_rows: int,
) -> str:
    """Build a concise, repeatable narrative from category statistics only."""
    active = sorted(
        (
            (category, count)
            for category, count in category_counts.items()
            if count > 0 and category != CAT_OTHER
        ),
        key=lambda item: (-item[1], item[0]),
    )
    if not phishing_rows:
        return (
            f"No phishing-labelled messages were found in the {total_rows:,} scanned rows. "
            "Continue encouraging users to report suspicious messages so emerging patterns can be tracked."
        )

    other_count = max(0, int(category_counts.get(CAT_OTHER, 0)))
    other_pct = round(other_count / phishing_rows * 100)
    if active:
        top_category, top_count = active[0]
        top_pct = round(top_count / phishing_rows * 100)
        narrative = (
            f"{top_category} was the leading identified threat with {top_count:,} reports "
            f"({top_pct}% of phishing-labelled messages)."
        )
        if len(active) > 1:
            second_category, second_count = active[1]
            narrative += (
                f" {second_category} was the next most common pattern with "
                f"{second_count:,} reports."
            )
    else:
        narrative = "No message matched a named threat category in this upload."

    if other_count:
        narrative += (
            f" {other_count:,} messages ({other_pct}%) remain Other/Uncategorized and should "
            "be reviewed as samples to improve future keyword coverage."
        )
    else:
        narrative += " Every phishing-labelled message matched a defined category."

    narrative += (
        " Prioritize awareness messaging for the leading category and review category trends "
        "after each upload."
    )
    return narrative


# ---------------------------------------------------------------------------
# Data ingestion
# ---------------------------------------------------------------------------

def fetch_reported_emails(
    s3_client,
    bucket: str,
    object_keys: list[str] | None = None,
) -> tuple[list[str], list[str], int]:
    """Read explicitly triggered objects, or list the bucket for manual runs."""
    if object_keys is None:
        discovered: list[str] = []
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            discovered.extend(obj["Key"] for obj in page.get("Contents", []))
        object_keys = discovered

    unique_keys = list(dict.fromkeys(object_keys))
    all_texts: list[str] = []
    processed_keys: list[str] = []
    total_rows = 0

    for key in unique_keys:
        logger.info("Reading s3://%s/%s", bucket, key)
        try:
            response = s3_client.get_object(Bucket=bucket, Key=key)
            content_length = int(response.get("ContentLength", 0) or 0)
            if content_length > MAX_INPUT_BYTES:
                raise ValueError(
                    f"Object is {content_length} bytes; limit is {MAX_INPUT_BYTES} bytes"
                )
            raw_bytes = response["Body"].read(MAX_INPUT_BYTES + 1)
            if len(raw_bytes) > MAX_INPUT_BYTES:
                raise ValueError(f"Object exceeds the {MAX_INPUT_BYTES}-byte input limit")
            raw = raw_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            raise RuntimeError(f"Could not read source object {key}: {exc}") from exc

        if key.lower().endswith((".jsonl", ".ndjson")):
            texts, rows = _parse_jsonl(raw)
        else:
            texts, rows = _parse_csv(raw)

        if total_rows + rows > MAX_INPUT_ROWS:
            raise ValueError(
                f"Upload contains more than the {MAX_INPUT_ROWS:,}-row processing limit"
            )
        all_texts.extend(texts)
        total_rows += rows
        processed_keys.append(key)

    return all_texts, processed_keys, total_rows


def _parse_csv(raw: str) -> tuple[list[str], int]:
    """Parse rows incrementally so large CSV files are not duplicated in memory."""
    texts: list[str] = []
    total = 0
    reader = csv.reader(io.StringIO(raw))
    try:
        first_row = next(reader)
    except StopIteration:
        return [], 0

    label_col, text_col = _detect_csv_columns(first_row)
    has_header = label_col is not None
    if not has_header:
        label_col, text_col = 0, 1
        pending_rows = (first_row,)
    else:
        pending_rows = ()

    for row in chain(pending_rows, reader):
        if len(row) <= max(label_col, text_col):
            continue
        total += 1
        if _is_phishing(row[label_col]):
            texts.append(row[text_col])
    return texts, total


def _detect_csv_columns(header_row: list[str]) -> tuple:
    label_names = {"label", "class", "category", "spam", "is_phishing", "type"}
    text_names  = {"text", "body", "message", "email", "content", "subject"}
    label_col = text_col = None
    for i, cell in enumerate(header_row):
        n = cell.strip().lower()
        if n in label_names:
            label_col = i
        if n in text_names:
            text_col = i
    if label_col is None and text_col is None:
        return None, None
    return (
        0 if label_col is None else label_col,
        1 if text_col is None else text_col,
    )


def _parse_jsonl(raw: str) -> tuple[list[str], int]:
    label_keys = [
        "label", "Label", "class", "Class", "category", "spam", "is_phishing",
    ]
    text_keys  = ["text", "Text", "body", "Body", "message", "email", "content"]
    texts: list[str] = []
    total = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        label = next((obj[k] for k in label_keys if k in obj), None)
        text  = next((obj[k] for k in text_keys  if k in obj), None)
        if label is not None and text is not None and _is_phishing(str(label)):
            texts.append(str(text))
    return texts, total


def _is_phishing(label: str) -> bool:
    return label.strip().lower() in PHISHING_LABELS


# ---------------------------------------------------------------------------
# Source bucket cleanup
# ---------------------------------------------------------------------------

def clear_source_bucket(s3_client, bucket: str, keys: list[str]) -> None:
    if not keys:
        return
    for i in range(0, len(keys), 1000):
        batch = [{"Key": k} for k in keys[i:i + 1000]]
        s3_client.delete_objects(
            Bucket=bucket,
            Delete={"Objects": batch, "Quiet": True},
        )
    logger.info("Cleared %d object(s) from s3://%s", len(keys), bucket)


# ---------------------------------------------------------------------------
# Stats CSV
# ---------------------------------------------------------------------------

def render_stats_csv(category_counts: dict[str, int], period_label: str) -> str:
    total  = sum(category_counts.values())
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["period", "category", "count", "percentage"])
    for cat, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
        pct = round(count / total * 100, 2) if total else 0.0
        writer.writerow([period_label, cat, count, pct])
    return output.getvalue()


# ---------------------------------------------------------------------------
# S3 write
# ---------------------------------------------------------------------------

def write_output(
    s3_client,
    bucket: str,
    key: str,
    body: str,
    content_type: str = "text/html",
    cache_control: str = "no-store",
) -> None:
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=body.encode("utf-8"),
        ContentType=content_type,
        CacheControl=cache_control,
    )
