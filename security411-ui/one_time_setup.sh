#!/usr/bin/env bash
# one_time_setup.sh
# -----------------
# Creates a small public S3 bucket to host the CloudFormation template and
# Lambda zip files, uploads everything, and prints a "Launch Stack" URL.
#
# Run this from inside the security411-ui/ directory (where this script lives),
# or from the project root -- the script auto-detects its own location.
#
# Usage
# -----
#   bash one_time_setup.sh
#
# Prerequisites
# -------------
#   - AWS CLI configured (aws configure, env vars, or IAM role in CloudShell)
#   - zip available
#
# Known past failure mode (already fixed here)
# --------------------------------------------
#   Under `set -e`, `REGION=$(aws configure get region)` exits immediately
#   with a non-zero code if no default region is configured in CloudShell.
#   This script uses `|| echo ""` to guard that call and falls back to
#   us-east-1 if the region is empty.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------------------------------------------------------------------------
# Determine region (safe: never exits on empty)
# ---------------------------------------------------------------------------
REGION=$(aws configure get region 2>/dev/null || echo "")
if [[ -z "${REGION}" ]]; then
  REGION="${AWS_DEFAULT_REGION:-us-east-1}"
  echo "No default region found; using ${REGION}."
  echo "Set AWS_DEFAULT_REGION or run 'aws configure' to override."
fi

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# ---------------------------------------------------------------------------
# Setup bucket name (globally unique, based on account + region)
# ---------------------------------------------------------------------------
SETUP_BUCKET="security411-setup-${ACCOUNT_ID}-${REGION}"
RELEASE_ID=$(date -u +%Y%m%dT%H%M%SZ)
LAMBDA_ZIP_NAME="security411-lambda.zip"
WEBSITE_DEPLOY_ZIP_NAME="security411-website-deploy.zip"
LAMBDA_ZIP_KEY="releases/${RELEASE_ID}/${LAMBDA_ZIP_NAME}"
WEBSITE_DEPLOY_ZIP_KEY="releases/${RELEASE_ID}/${WEBSITE_DEPLOY_ZIP_NAME}"
TEMPLATE_KEY="template.yaml"

echo ""
echo "======================================================="
echo "  Security 411 — One-Time Setup"
echo "  Account : ${ACCOUNT_ID}"
echo "  Region  : ${REGION}"
echo "  Bucket  : ${SETUP_BUCKET}"
echo "======================================================="
echo ""

# ---------------------------------------------------------------------------
# Step 1: Create the setup bucket (public read, so CloudFormation can fetch)
# ---------------------------------------------------------------------------
echo "[1/6] Creating setup bucket: ${SETUP_BUCKET}"

if [[ "${REGION}" == "us-east-1" ]]; then
  aws s3api create-bucket \
    --bucket "${SETUP_BUCKET}" \
    --region "${REGION}" 2>/dev/null || true
else
  aws s3api create-bucket \
    --bucket "${SETUP_BUCKET}" \
    --region "${REGION}" \
    --create-bucket-configuration LocationConstraint="${REGION}" 2>/dev/null || true
fi

# Disable Block Public Access so CloudFormation can fetch the template
aws s3api put-public-access-block \
  --bucket "${SETUP_BUCKET}" \
  --public-access-block-configuration \
  "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"

# Public read bucket policy
aws s3api put-bucket-policy \
  --bucket "${SETUP_BUCKET}" \
  --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [{
      \"Sid\": \"PublicRead\",
      \"Effect\": \"Allow\",
      \"Principal\": \"*\",
      \"Action\": \"s3:GetObject\",
      \"Resource\": \"arn:aws:s3:::${SETUP_BUCKET}/*\"
    }]
  }"

echo "    Done."

# ---------------------------------------------------------------------------
# Step 2: Package the main Lambda
# ---------------------------------------------------------------------------
echo "[2/6] Packaging main Lambda from ${SCRIPT_DIR}/src/"

SRC_DIR="${SCRIPT_DIR}/src"
if [[ ! -d "${SRC_DIR}" ]]; then
  echo "ERROR: src/ directory not found at ${SRC_DIR}"
  exit 1
fi

LAMBDA_ZIP="/tmp/${LAMBDA_ZIP_NAME}"
cd "${SRC_DIR}"
zip -q -r "${LAMBDA_ZIP}" ./*.py
cd "${SCRIPT_DIR}"
echo "    Package: ${LAMBDA_ZIP} ($(du -sh "${LAMBDA_ZIP}" | cut -f1))"

# ---------------------------------------------------------------------------
# Step 3: Package the website-deployer Lambda
# ---------------------------------------------------------------------------
echo "[3/6] Packaging website-deployer Lambda from ${SCRIPT_DIR}/website_deploy/"

WEBSITE_DEPLOY_DIR="${SCRIPT_DIR}/website_deploy"
if [[ ! -d "${WEBSITE_DEPLOY_DIR}" ]]; then
  echo "ERROR: website_deploy/ directory not found at ${WEBSITE_DEPLOY_DIR}"
  exit 1
fi

WEBSITE_DEPLOY_ZIP="/tmp/${WEBSITE_DEPLOY_ZIP_NAME}"
cd "${WEBSITE_DEPLOY_DIR}"
zip -q -r "${WEBSITE_DEPLOY_ZIP}" website_deployer.py index.html dashboard.html
cd "${SCRIPT_DIR}"
echo "    Package: ${WEBSITE_DEPLOY_ZIP} ($(du -sh "${WEBSITE_DEPLOY_ZIP}" | cut -f1))"

# ---------------------------------------------------------------------------
# Step 4: Upload everything to the setup bucket
# ---------------------------------------------------------------------------
echo "[4/6] Uploading assets to s3://${SETUP_BUCKET}/"

aws s3 cp "${LAMBDA_ZIP}"          "s3://${SETUP_BUCKET}/${LAMBDA_ZIP_KEY}"
aws s3 cp "${WEBSITE_DEPLOY_ZIP}"  "s3://${SETUP_BUCKET}/${WEBSITE_DEPLOY_ZIP_KEY}"
aws s3 cp "${SCRIPT_DIR}/template.yaml" "s3://${SETUP_BUCKET}/${TEMPLATE_KEY}"

echo "    All assets uploaded."

# ---------------------------------------------------------------------------
# Step 5: Build the Launch Stack URL
# ---------------------------------------------------------------------------
echo "[5/6] Building Launch Stack URL"

TEMPLATE_URL="https://s3.amazonaws.com/${SETUP_BUCKET}/${TEMPLATE_KEY}"

# URL-encode the template URL for use in the console deep-link
ENCODED_URL=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${TEMPLATE_URL}', safe=''))")

LAUNCH_URL="https://console.aws.amazon.com/cloudformation/home?region=${REGION}#/stacks/create/review?templateURL=${ENCODED_URL}&stackName=security411"

# ---------------------------------------------------------------------------
# Step 6: Build the Launch Stack URL and create a client-friendly launch page
# ---------------------------------------------------------------------------
echo "[6/6] Building Launch Stack URL and client access page"

TEMPLATE_URL="https://s3.amazonaws.com/${SETUP_BUCKET}/${TEMPLATE_KEY}"
ENCODED_URL=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${TEMPLATE_URL}', safe=''))")
LAUNCH_URL="https://console.aws.amazon.com/cloudformation/home?region=${REGION}#/stacks/create/review?templateURL=${ENCODED_URL}&stackName=security411&param_TemplatesBucketName=${SETUP_BUCKET}&param_LambdaZipKey=${LAMBDA_ZIP_KEY}&param_WebsiteDeployZipKey=${WEBSITE_DEPLOY_ZIP_KEY}"

# Write a human-friendly HTML launch page to the setup bucket
# Anyone with the URL can click "Deploy to AWS" without touching a terminal
cat > /tmp/security411-launch.html << HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Deploy Security 411 — Hartnell College IT</title>
<style>
  body { font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; padding: 40px 20px; color: #222; }
  .card { max-width: 600px; margin: 0 auto; background: #fff; border-radius: 8px;
          border: 1px solid #ddd; padding: 40px; }
  .logo { background: #1a3a5c; color: #fff; border-radius: 6px 6px 0 0;
          margin: -40px -40px 32px; padding: 28px 40px; }
  .eyebrow { font-size: 11px; letter-spacing: 2px; text-transform: uppercase;
             color: #c8a951; font-weight: bold; }
  h1 { font-size: 22px; margin: 8px 0 4px; }
  .tagline { font-size: 13px; color: #aac4e0; }
  h2 { font-size: 15px; color: #1a3a5c; margin: 24px 0 12px; }
  p { font-size: 14px; line-height: 1.7; color: #444; margin: 0 0 12px; }
  ol { font-size: 14px; line-height: 1.9; color: #444; padding-left: 20px; margin: 0 0 24px; }
  .btn { display: inline-block; background: #1a3a5c; color: #fff; text-decoration: none;
         padding: 14px 32px; border-radius: 5px; font-size: 16px; font-weight: bold;
         margin: 8px 0; }
  .btn:hover { background: #14304e; }
  .btn-gold { background: #c8a951; color: #1a3a5c; }
  .note { font-size: 12px; color: #888; margin-top: 8px; }
  .divider { border: none; border-top: 1px solid #eee; margin: 24px 0; }
</style>
</head>
<body>
<div class="card">
  <div class="logo">
    <div class="eyebrow">Hartnell College · Information Technology</div>
    <h1 style="color:#fff">Security 411</h1>
    <div class="tagline">Monthly phishing threat analysis · One-click AWS deployment</div>
  </div>

  <h2>Deploy to Your AWS Account</h2>
  <p>Click the button below to deploy Security 411 in your AWS account.
     You will need to be logged in to the AWS Console.</p>

  <ol>
    <li>Click <strong>Deploy to AWS</strong> below</li>
    <li>Check the <em>"I acknowledge that AWS CloudFormation might create IAM resources"</em> box</li>
    <li>Click <strong>Create stack</strong></li>
    <li>Wait ~2 minutes for <strong>CREATE_COMPLETE</strong></li>
    <li>Open the <strong>Outputs tab</strong> and click <strong>WebsiteURL</strong></li>
  </ol>

  <a href="${LAUNCH_URL}" class="btn" target="_blank">&#x1F680; Deploy to AWS</a>
  <p class="note">Opens AWS CloudFormation in a new tab. No command line needed.</p>

  <hr class="divider">

  <h2>What Gets Deployed</h2>
  <p>A fully automated pipeline that ingests community-reported phishing emails
     and generates four monthly outputs:</p>
  <ul style="font-size:14px;line-height:1.9;color:#444;padding-left:20px;margin:0 0 16px">
    <li><strong>Executive Summary</strong> — ranked threat table for cabinet</li>
    <li><strong>Student Email</strong> — awareness bulletin for students</li>
    <li><strong>Staff &amp; Faculty Email</strong> — staff-specific framing</li>
    <li><strong>Newsletter Clip</strong> — "Dear Panthers" IT alert format</li>
  </ul>
  <p>Plus a live <strong>threat dashboard</strong> with automatically generated category insights.</p>
  <p>All classification and summaries run locally in Lambda with no external model service.</p>

  <hr class="divider">
  <p class="note" style="text-align:center">
    Questions? Contact IT at
    <a href="mailto:cybersafe@hartnell.edu" style="color:#1a3a5c">cybersafe@hartnell.edu</a>
  </p>
</div>
</body>
</html>
HTMLEOF

aws s3 cp /tmp/security411-launch.html \
  "s3://${SETUP_BUCKET}/launch.html" \
  --content-type "text/html"

CLIENT_URL="https://${SETUP_BUCKET}.s3.amazonaws.com/launch.html"

# Save all URLs to a permanent file
cat > ~/security411-urls.txt << EOF
Security 411 — Important URLs
==============================
Setup bucket    : ${SETUP_BUCKET}
Template URL    : ${TEMPLATE_URL}

CLIENT DEPLOY PAGE (share this with Chelsy):
  ${CLIENT_URL}

DIRECT LAUNCH STACK URL (for IT staff):
  ${LAUNCH_URL}

After stack deploys, find WebsiteURL in the CloudFormation Outputs tab.
EOF

echo ""
echo "======================================================="
echo "  SETUP COMPLETE"
echo "======================================================="
echo ""
echo "  Share this URL with Chelsy — she clicks it to deploy:"
echo ""
echo "  ${CLIENT_URL}"
echo ""
echo "  IT staff can use the direct Launch Stack URL:"
echo "  ${LAUNCH_URL}"
echo ""
echo "  All URLs saved to: ~/security411-urls.txt"
echo "  (run 'cat ~/security411-urls.txt' anytime to retrieve them)"
echo "======================================================="
