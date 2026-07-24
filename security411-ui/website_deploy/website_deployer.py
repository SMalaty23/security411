"""
website_deployer.py
-------------------
CloudFormation custom-resource Lambda that publishes the static website
files (index.html, dashboard.html) to WebsiteBucket at stack-create time.

How it works
------------
CloudFormation calls this Lambda as a Custom::WebsiteDeploy resource.
The Lambda:
  1. Reads index.html and dashboard.html from its own deployment package
     (they are bundled in the same zip as this file).
  2. Replaces the %%SOURCE_BUCKET%%, %%DRAFTS_BUCKET%%, %%AWS_REGION%%
     placeholders with real values from environment variables.
  3. Uploads both files to WebsiteBucket with public-read content type.
  4. Sends a SUCCESS or FAILED signal back to CloudFormation via the
     pre-signed S3 URL in the ResponseURL field of the event.

On stack DELETE, it sends SUCCESS immediately without removing the bucket
contents (the bucket has DeletionPolicy: Retain anyway).

Environment variables (set by CloudFormation)
---------------------------------------------
  WEBSITE_BUCKET   name of the website S3 bucket
  SOURCE_BUCKET    name of the source (upload) S3 bucket
  DRAFTS_BUCKET    name of the drafts S3 bucket
"""

from __future__ import annotations

import json
import logging
import os
import urllib.request
from pathlib import Path

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

WEBSITE_BUCKET = os.environ.get("WEBSITE_BUCKET", "")
SOURCE_BUCKET  = os.environ.get("SOURCE_BUCKET",  "")
DRAFTS_BUCKET  = os.environ.get("DRAFTS_BUCKET",  "")

# Files bundled in the same zip as this module
_HERE = Path(__file__).parent
_FILES = {
    "index.html":     "text/html",
    "dashboard.html": "text/html",
}


def handler(event, context):
    """CloudFormation custom resource handler."""
    logger.info("Event: %s", json.dumps(event, default=str))

    request_type  = event.get("RequestType", "Create")
    response_url  = event["ResponseURL"]
    stack_id      = event["StackId"]
    request_id    = event["RequestId"]
    logical_id    = event["LogicalResourceId"]
    physical_id   = event.get("PhysicalResourceId", "WebsiteDeployResource")

    if request_type == "Delete":
        # Nothing to delete — bucket has DeletionPolicy: Retain
        send_response(response_url, stack_id, request_id, logical_id,
                      physical_id, "SUCCESS", "Deleted (no-op)")
        return

    # Create or Update — deploy the website files
    try:
        region = os.environ.get("AWS_REGION", boto3.session.Session().region_name or "us-east-1")
        deploy_website(region)
        send_response(response_url, stack_id, request_id, logical_id,
                      physical_id, "SUCCESS", "Website deployed successfully",
                      data={"WebsiteBucket": WEBSITE_BUCKET})
    except Exception as exc:
        logger.exception("Website deploy failed")
        send_response(response_url, stack_id, request_id, logical_id,
                      physical_id, "FAILED", str(exc))


def deploy_website(region: str) -> None:
    """Read, patch, and upload all website files to WebsiteBucket."""
    if not WEBSITE_BUCKET:
        raise ValueError("WEBSITE_BUCKET environment variable is not set.")

    s3 = boto3.client("s3")

    for filename, content_type in _FILES.items():
        src_path = _HERE / filename
        if not src_path.exists():
            raise FileNotFoundError(
                f"{filename} not found in deployer package at {src_path}. "
                f"Make sure index.html and dashboard.html are in website_deploy/ "
                f"when the zip is built."
            )

        content = src_path.read_text(encoding="utf-8")

        # Replace placeholders
        content = content.replace("%%SOURCE_BUCKET%%", SOURCE_BUCKET)
        content = content.replace("%%DRAFTS_BUCKET%%", DRAFTS_BUCKET)
        content = content.replace("%%AWS_REGION%%",    region)

        if len(content) < 100:
            raise ValueError(
                f"{filename} is suspiciously small after patching ({len(content)} bytes). "
                f"SOURCE_BUCKET={SOURCE_BUCKET!r}, DRAFTS_BUCKET={DRAFTS_BUCKET!r}, REGION={region!r}"
            )

        # Verify placeholders were replaced
        for placeholder in ("%%SOURCE_BUCKET%%", "%%DRAFTS_BUCKET%%", "%%AWS_REGION%%"):
            if placeholder in content:
                raise ValueError(
                    f"Placeholder {placeholder} was not replaced in {filename}. "
                    f"Check environment variables."
                )

        logger.info("Patched %s: %d bytes, region=%s", filename, len(content), region)

        s3.put_object(
            Bucket=WEBSITE_BUCKET,
            Key=filename,
            Body=content.encode("utf-8"),
            ContentType=content_type,
        )
        logger.info("Uploaded %s to s3://%s/%s", filename, WEBSITE_BUCKET, filename)


def send_response(
    response_url: str,
    stack_id: str,
    request_id: str,
    logical_id: str,
    physical_id: str,
    status: str,
    reason: str = "",
    data: dict | None = None,
) -> None:
    """Send the CloudFormation custom-resource response via HTTPS PUT."""
    body = {
        "Status":             status,
        "Reason":             reason or status,
        "PhysicalResourceId": physical_id,
        "StackId":            stack_id,
        "RequestId":          request_id,
        "LogicalResourceId":  logical_id,
        "Data":               data or {},
    }
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        response_url,
        data=payload,
        method="PUT",
        headers={"Content-Type": "", "Content-Length": str(len(payload))},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            logger.info("CFN response sent: %s %s", resp.status, resp.reason)
    except Exception as exc:
        # Log but don't raise — if the PUT fails CloudFormation will time out
        # on its own; raising here would mask the original error.
        logger.error("Failed to send CFN response: %s", exc)
