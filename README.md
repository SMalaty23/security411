# Security 411

Security 411 is a serverless AWS application that converts labelled phishing-email reports into communication-ready security awareness material. An administrator uploads a CSV or JSONL report through a static website; the application categorizes phishing messages with local, auditable rules and generates an executive summary, student email, staff/faculty email, newsletter, statistics, and a visual dashboard.

The current solution is fully deterministic and has **no external AI/model dependency**.

## What It Produces

| Output | Intended use |
|---|---|
| Executive Summary | Ranked category data, narratives, targets, and recommendations for leadership |
| Student Email | Student-focused awareness bulletin |
| Staff & Faculty Email | Guidance tailored to institutional and financial workflows |
| Newsletter | Customized “Threat of the Month” content with top categories and totals |
| Category Statistics | CSV counts and percentages used by the dashboard |
| Threat Dashboard | Browser-based category metrics and direct links to the latest drafts |

## How It Works

```text
Browser upload
    -> Source S3 bucket
    -> S3 ObjectCreated event
    -> Python Lambda
         - validate and parse CSV/JSONL
         - keep phishing/spam-labelled rows
         - classify into 20 local categories
         - calculate deterministic insights
         - render HTML drafts and statistics
    -> immutable runs/<run-id>/ artifacts in the Drafts S3 bucket
    -> S3-hosted results page and dashboard
```

For the complete architecture, processing lifecycle, AWS component map, design decisions, limits, and production considerations, see **[SOLUTION_OVERVIEW.md](SOLUTION_OVERVIEW.md)**.

## Supported Inputs

- CSV with label and message-text columns
- Headerless CSV where column 0 is the label and column 1 is the message
- JSONL/NDJSON using supported label and text fields
- Maximum object size: **100 MB**
- Maximum parsed rows: **50,000**

Recognized phishing labels include `PHISHING`, `SPAM`, `1`, `true`, and `yes`, case-insensitively. Benign rows are counted as scanned but are not categorized as scams.

Example:

```csv
label,text
PHISHING,Your university mailbox will be disabled unless you verify your account.
PHISHING,You were selected for a paid internship. Deposit this check to buy equipment.
BENIGN,Reminder that the department meeting begins tomorrow at ten.
```

## Threat Categories

The classifier supports 20 categories:

- Executive/CEO Impersonation (BEC)
- Gift Card Scam
- Invoice/Wire Fraud
- Credential Phishing
- Prize/Lottery
- Advance-Fee/Inheritance
- Tech Support
- Job/Employment
- Package Delivery
- Fake Voicemail
- Fake E-Signature
- Banking Impersonation
- Romance
- Crypto/Investment
- Credit/Debt Relief
- Health/Pharmacy Spam
- Counterfeit/Retail Scam
- Adult/Dating Spam
- Malicious Attachment/Download
- Other/Uncategorized

Messages remain `Other/Uncategorized` when no maintained rule matches confidently. The application does not force unreliable categories.

## Deploy to AWS

Deployment is an **IT administrator task**. After deployment, end users only need the website URL.

### Prerequisites

- AWS account with permission to create IAM, Lambda, S3, and CloudFormation resources
- AWS CloudShell or another Bash environment with AWS CLI, Python 3, and `zip`

### Deploy from GitHub

In AWS CloudShell:

```bash
git clone https://github.com/YOUR-ORG/security411.git
cd security411/security411-ui
bash one_time_setup.sh
```

The script:

1. Packages the processing Lambda and website deployer
2. Uploads versioned deployment assets to an S3 setup bucket
3. Uploads the CloudFormation template
4. Publishes a client-friendly deployment page
5. Prints the deployment and CloudFormation launch URLs

Open the generated launch URL, acknowledge IAM resource creation, create the stack, and wait for `CREATE_COMPLETE`. Then open `WebsiteURL` from the CloudFormation **Outputs** tab.

If you do not yet have a GitHub repository, use the publishing commands in the final section below after creating an empty repository on GitHub.

## End-User Workflow

1. Open `WebsiteURL`.
2. Select or drag in a CSV/JSONL report.
3. Click **Generate Drafts**.
4. Wait for the exact upload run to complete.
5. Review the four generated drafts.
6. Open the dashboard for category metrics.

The drafts are intended for human review before distribution.

## Repository Structure

```text
README.md
SOLUTION_OVERVIEW.md
.gitignore
security411-ui/
  one_time_setup.sh
  template.yaml
  src/
    lambda_function.py
    scam_classifier.py
    category_guidance.py
    executive_summary_template.py
    audience_email_template.py
    newsletter_template.py
  website_deploy/
    index.html
    dashboard.html
    website_deployer.py
```

## Security Notice

The included CloudFormation stack prioritizes simple demonstration access and currently uses public S3 policies for browser uploads and generated drafts. Do not upload real sensitive email content to a public demonstration deployment.

Before production use, replace anonymous access with authenticated or presigned uploads, make generated drafts private, restrict CORS origins, configure retention, and apply the institution’s encryption and data-handling requirements. See [Security and Production Considerations](SOLUTION_OVERVIEW.md#8-security-and-production-considerations).

## Implementation Notes

- Python 3.12 Lambda, 1,024 MB memory, five-minute timeout
- Rule-based classification is local, explainable, and free of per-message model charges
- Per-run S3 keys prevent concurrent uploads from overwriting one another’s results
- The per-run manifest is published only after all artifacts succeed
- `runs/latest.json` lets the dashboard load the newest completed run
- Processed source objects are deleted only after successful output generation
- SES and QuickSight are not required

## Publishing This Repository

Create an empty GitHub repository, then run from this project root:

```bash
git commit -m "Initial Security 411 release"
git branch -M main
git remote add origin https://github.com/YOUR-ORG/security411.git
git push -u origin main
```

Replace `YOUR-ORG` with your GitHub username or organization. Review the staged files with `git status` before committing.

---

Built for the Hartnell College IT Security 411 project.
