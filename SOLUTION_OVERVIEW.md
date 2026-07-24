# Security 411 — Solution Overview

## 1. Purpose

Security 411 turns a labelled collection of reported emails into communication-ready security awareness material. An IT administrator uploads a CSV or JSONL file through a static website. The application identifies rows already labelled as phishing or spam, categorizes them into recognizable threat themes, calculates category statistics, and generates four HTML drafts plus a browser-based dashboard.

The solution is intentionally deterministic and model-free. It does not send email content to an external AI service, does not require model access, and does not incur per-message model charges. Classification is performed with maintained local rules, while narrative summaries are calculated directly from category counts.

## 2. User Experience

### End user

1. Open the Security 411 website.
2. Select or drag in a CSV/JSONL report.
3. Click **Generate Drafts**.
4. Wait for the matching run to complete.
5. Open the executive summary, student email, staff/faculty email, or newsletter.
6. Review the category dashboard.

End users do not need AWS Console or CloudShell access after deployment.

### IT administrator

An administrator deploys the application once with CloudFormation. The included setup script packages the Lambda functions, uploads versioned deployment assets to S3, publishes a client-friendly launch page, and produces a CloudFormation launch URL.

## 3. High-Level Architecture

```text
User browser
    |
    | HTTPS PUT: CSV or JSONL
    v
Source S3 bucket
    |
    | ObjectCreated event containing the exact uploaded key
    v
Security 411 Lambda (Python 3.12)
    |-- validates file size and row count
    |-- reads CSV/JSONL
    |-- keeps phishing/spam-labelled rows
    |-- applies local category rules
    |-- calculates deterministic insights
    |-- renders HTML and statistics
    |
    v
Drafts S3 bucket
    |-- runs/<run-id>/executive-summary.html
    |-- runs/<run-id>/student-email.html
    |-- runs/<run-id>/staff-email.html
    |-- runs/<run-id>/newsletter.html
    |-- runs/<run-id>/category-stats.csv
    |-- runs/<run-id>/manifest.json
    `-- runs/latest.json

Website S3 bucket
    |-- index.html: upload and results interface
    `-- dashboard.html: category visualization and draft links
```

## 4. AWS Components

| Component | Responsibility |
|---|---|
| Source S3 bucket | Receives uploaded CSV/JSONL files and triggers processing |
| Security 411 Lambda | Parses, filters, categorizes, summarizes, renders, and cleans up source objects |
| Drafts S3 bucket | Stores immutable per-run HTML drafts, statistics, and manifests |
| Website S3 bucket | Hosts the static upload interface and dashboard |
| Website deployer Lambda | Publishes website files during CloudFormation deployment |
| IAM execution role | Grants the Lambda functions only the S3 and logging permissions required by the stack |
| CloudWatch Logs | Records run IDs, row counts, category counts, output locations, cleanup, and errors |
| CloudFormation | Creates and connects all AWS resources consistently |

No SES or QuickSight resources are required. Generated messages are reviewed in S3 and sent manually through the institution's normal communication process. The dashboard uses Chart.js in the browser.

## 5. Processing Lifecycle

### 5.1 Upload correlation

The browser creates an identifier such as:

```text
upload-1784849733607
```

The source object uses that prefix. The Lambda reads the exact object key from the S3 event instead of scanning and combining every object in the bucket. This isolates concurrent uploads.

### 5.2 Input validation

The runtime accepts:

- CSV files with a label column and a message-text column
- Headerless CSV where column 0 is the label and column 1 is the text
- JSONL/NDJSON with supported label and text fields
- Up to 100 MB per object
- Up to 50,000 parsed rows per run

Recognized phishing labels include `PHISHING`, `SPAM`, `1`, `true`, and `yes` (case-insensitive). Benign rows count toward scanned totals but are not categorized as scams.

### 5.3 Local classification

`scam_classifier.py` normalizes HTML entities, removes markup, normalizes whitespace, and inspects the beginning of each phishing message. It checks specific phrases in priority order so a precise pattern, such as gift-card purchasing, wins over a broader pattern.

The 20 output categories are:

1. Executive/CEO Impersonation (BEC)
2. Gift Card Scam
3. Invoice/Wire Fraud
4. Credential Phishing
5. Prize/Lottery
6. Advance-Fee/Inheritance
7. Tech Support
8. Job/Employment
9. Package Delivery
10. Fake Voicemail
11. Fake E-Signature
12. Banking Impersonation
13. Romance
14. Crypto/Investment
15. Credit/Debt Relief
16. Health/Pharmacy Spam
17. Counterfeit/Retail Scam
18. Adult/Dating Spam
19. Malicious Attachment/Download
20. Other/Uncategorized

The rules include higher-education patterns such as BankMobile and financial-aid refunds, scholarship or emergency-grant fees, fake paid internships, student-loan relief, Canvas or mailbox verification, MFA resets, and QR-code credential lures.

Messages that do not confidently match remain `Other/Uncategorized`; the application does not force an unreliable category.

### 5.4 Deterministic insight generation

The application ranks active categories and calculates their percentage of phishing-labelled rows. It then produces a repeatable summary containing:

- The leading identified category and its share
- The second category when present
- The number and percentage left uncategorized
- A recommendation to prioritize awareness for the leading pattern and review uncategorized samples

No email content or statistics leave the AWS account for analysis.

### 5.5 Output rendering

The Lambda generates:

| Artifact | Purpose |
|---|---|
| Executive summary | Ranked category table, category narratives, targets, and management recommendations |
| Student email | Student-focused awareness copy and response guidance |
| Staff/faculty email | Staff-focused guidance for institutional and financial workflows |
| Newsletter | A customized “Threat of the Month” message with scan totals and top-three categories |
| Category statistics CSV | Category counts and percentages consumed by the dashboard |
| Manifest | Run metadata and immutable S3 keys for all artifacts |

Dynamic narrative text is HTML-escaped before being inserted into output templates.

### 5.6 Immutable run storage

Every completed run writes to a unique S3 prefix:

```text
runs/<run-id>/...
```

The per-run manifest is written only after all artifacts succeed. The browser polls that exact manifest, preventing an older run from being mistaken for the current upload. `runs/latest.json` points the dashboard to the newest completed run while preserving earlier artifacts under immutable keys.

### 5.7 Cleanup

After all artifacts and manifests are written, the Lambda deletes the processed source object. Failed runs leave the source object available for diagnosis or retry.

## 6. Website Behavior

`index.html` provides drag-and-drop upload, progress messaging, exact-run polling, and direct links to generated artifacts.

`dashboard.html` loads `runs/latest.json`, follows the run-specific statistics key, displays category volumes and summary metrics, and links to the same immutable drafts. Query-string cache tokens prevent browsers from displaying outdated content.

The website files contain deployment placeholders for bucket names and region. `website_deployer.py` replaces those placeholders when CloudFormation creates or updates the stack.

## 7. Design Decisions

### Deterministic rules instead of an LLM

This approach was selected because it is predictable, fast, auditable, inexpensive, and does not require Marketplace/model permissions. Administrators can explain why a category matched by reviewing its phrases. The tradeoff is that new campaign language may remain uncategorized until rules are updated.

### Human review before sending

The system produces drafts rather than automatically sending messages. This keeps communications under IT review and avoids introducing SES, recipient management, or accidental mass-mail risks.

### Per-run artifacts

Run-specific paths prevent concurrent uploads from overwriting the files a user is about to open. They also provide a foundation for future trend and history features.

## 8. Security and Production Considerations

The included stack is optimized for a demonstration and simple client access. Its browser upload and draft access use public S3 policies. Before production use with sensitive institutional data, consider:

- Replacing anonymous uploads with authenticated or presigned uploads
- Making the drafts bucket private and issuing short-lived download URLs
- Adding S3 lifecycle policies for automatic retention/deletion
- Enabling server-side encryption with a managed KMS key if required
- Restricting accepted origins in S3 CORS rules
- Adding malware scanning for uploaded objects
- Adding CloudWatch alarms for Lambda errors, throttles, and duration
- Removing or anonymizing personal data before upload

Do not use real sensitive email content in a public demonstration environment.

## 9. Current Limits

- Maximum object size: 100 MB
- Maximum parsed rows: 50,000
- Lambda timeout: 5 minutes
- Lambda memory: 1,024 MB
- Dashboard displays the latest run, although earlier run files remain in S3
- Classification quality depends on maintained keyword coverage
- Uncategorized messages require human review and rule refinement

## 10. Extension Points

Useful future additions include:

1. An administrator review queue for representative `Other/Uncategorized` messages
2. Category rules stored in a versioned S3 JSON file so updates do not require code deployment
3. Historical trend charts across immutable run manifests
4. Authenticated uploads and private draft downloads
5. PDF or ZIP export of all run artifacts
6. A pre-upload validation screen showing columns, file size, and estimated row count
7. S3 lifecycle policies and configurable retention

## 11. Repository Map

```text
security411-ui/
  one_time_setup.sh                 Package and publish deployment assets
  template.yaml                     CloudFormation stack
  src/
    lambda_function.py              Processing orchestration and S3 lifecycle
    scam_classifier.py              Local category rules
    category_guidance.py            Category explanations and response guidance
    executive_summary_template.py   Executive HTML renderer
    audience_email_template.py      Student and staff HTML renderer
    newsletter_template.py          Newsletter HTML renderer
  website_deploy/
    index.html                      Upload and results page
    dashboard.html                  Category dashboard
    website_deployer.py             CloudFormation website publisher
```

## 12. Deployment Summary

1. An AWS administrator clones or downloads the repository.
2. In AWS CloudShell, run `security411-ui/one_time_setup.sh`.
3. The script packages source files and uploads versioned assets to a setup bucket.
4. Open the generated CloudFormation launch URL.
5. Create the stack and acknowledge IAM resource creation.
6. Open `WebsiteURL` from the stack outputs.
7. Share only the website URL with end users.

See [README.md](README.md) for the concise deployment and usage instructions.
