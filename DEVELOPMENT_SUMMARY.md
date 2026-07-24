# Security 411 — Development Summary (Everything We Did)

This document is a narrative of the work done on Security 411: where it started,
the decisions made, what changed, and why. It complements the other docs:

- `SECURITY411_EXPLAINED.md` — plain-language explainer for a non-technical audience
- `SOLUTION_OVERVIEW.md` — architecture reference
- `PROJECT_SUMMARY_AND_EXPANSION_GUIDE.md` — status + how to expand categories
- **This file** — the story of what was built and changed

---

## 1. Starting point

Security 411 is a serverless AWS pipeline for Hartnell College that turns a file
of reported phishing/spam emails into ready-to-send awareness content (executive
summary, student email, staff email, newsletter) plus a category stats file and a
threat dashboard. The core flow already existed: upload a file → an S3 event
triggers a Lambda → the Lambda processes it → outputs are written to S3 and shown
on a static website.

The work in this engagement focused on five things:

1. Removing the AI/LLM dependency and making processing self-contained.
2. Improving how many messages get correctly categorized.
3. Making processing fast enough to run reliably.
4. Presenting `Other/Uncategorized` honestly and separately.
5. Fixing deployment problems and documenting the whole solution.

---

## 2. Removing the LLM (biggest architectural decision)

**What changed:** All runtime calls to AWS Bedrock / Claude were removed. The
IAM permission, environment variables, and UI claims tied to the model were
stripped out. Categorization and the narrative summaries are now generated
locally from maintained rules and category counts.

**Why:**
- The Bedrock/Marketplace path repeatedly failed on account permissions
  (`AccessDeniedException` on `aws-marketplace:Subscribe`).
- Local rules are **free**, **fast**, **deterministic** (same input → same
  output), and **private** (email content never leaves the AWS account).
- The determinism matters: leadership reports shouldn't change wording run to run.

**Result:** a fully self-contained pipeline with no external model dependency.

---

## 3. The classifier: from 20 to 24 categories + a structural detector

The classifier (`scam_classifier.py`) assigns each phishing message to a
category using tell-tale phrases. We grew it substantially based on **real data**
from `training_set.csv` (71 MB, 46,952 rows, 22,415 labelled phishing).

**New categories added (now 24 total = 23 named + Other):**
- **News/Media Alert Lure** — fake "CNN Daily Top 10 / CNN Alerts" video links.
- **Pirated/OEM Software Spam** — cheap Adobe/Microsoft "retail price" offers.
- **Survey/Rewards Scam** — "rewards program," "product test panel," paid surveys.
- **Image-Based/Obfuscated Spam** — see the structural detector below.

**Existing categories strengthened** with real wording found in the data:
credential phishing (fake mail-"quarantine"/"held messages" and fake Amazon Prime
"update payment/avoid service interruption"), adult/enhancement spam, health/
pharmacy (anatrim, hoodia, controlled-substance names), and counterfeit/replica goods.

**The structural detector (beyond keywords):** A large share of spam hides its
real message inside an **image** and pads the text with random novel excerpts to
beat word filters. After keyword rules fail, the classifier checks for base64
image headers (JPEG/PNG/GIF), `Content-Type: image/...`, attached image filenames
(`name="x.gif"`), and `content-id`/base64 blobs. These signatures effectively
never appear in normal text, so precision stays high. This one detector moved
coverage more than any batch of keywords.

**How we found what to add:** we built `sample_uncategorized.py`, a local tool
that runs the exact Lambda classifier against a labelled file, writes every
uncategorized message to `other_samples.csv`, and lists the most common phrases
in the `Other` bucket. Reading real examples is what revealed the CNN lure, the
software spam, the image-payload spam, and the fake-quarantine phish.

---

## 4. Coverage improvement (measured on real data)

Against the 22,415 labelled phishing rows:

| Stage | `Other/Uncategorized` |
|-------|----------------------|
| Start | 74.9% |
| + News/Media Alert Lure | 65.8% |
| + Pirated/OEM Software Spam | 62.9% |
| + Health expansion | 61.6% |
| + Survey/Rewards + adult/replica keywords | 55.1% |
| + **Structural image detector** | 48.9% |
| + Quarantine / fake-Prime / health-lure phrases | **46.6%** |

**The unsorted bucket was nearly halved (74.9% → 46.6%).**

**Why we stopped there (honest limit):** the remaining ~46% is dominated by
deliberate evasion that keyword rules can't safely classify — letters broken up
with spaces (`P o w e r  E n l a r g e`), leetspeak (`repl1ca`), and image-only
messages padded with random book text. Beating those needs fragile de-obfuscation
that would create wrong guesses, so we chose accuracy over a lower number. The
outputs always report the `Other` percentage so readers know how much remains.

---

## 5. Performance work

The client reported processing hanging for minutes. We measured and fixed it.

**Measurement:** on the real file, reading/parsing was fast (~1.3s); the
bottleneck was the keyword scan (~15.6s locally) because messages that match
nothing were checked against hundreds of phrases one at a time.

**What we tried and rejected:** a single big regex alternation — it was *slower*
(~36s) because Python's `re` retries every alternative at each position.

**What we shipped:** an **Aho-Corasick automaton** that scans each message once
regardless of how many phrases exist.
- Classification dropped from **~15.6s to ~5.6s** (2.8x), and it no longer slows
  down as categories are added.
- Verified **0 label mismatches** across all 22,415 messages vs. the old method —
  identical results, just faster.

**Lambda memory raised 1024 MB → 2048 MB.** Lambda CPU scales with memory, and a
full vCPU (needed for the single-threaded classifier) kicks in around 1792 MB.
Cost stays roughly flat because the function finishes proportionally faster.

Also raised input limits to **100 MB / 50,000 rows** and switched CSV parsing to
stream rows instead of building a second full copy in memory.

---

## 6. Presenting "Other/Uncategorized" separately

**Problem:** `Other` was ranked alongside real threats. Because it was often the
largest bucket, it dominated the dashboard chart and the ranked tables.

**Change:** `Other/Uncategorized` is now pulled out of every ranked view and
given its own labeled section:
- **Executive summary** — excluded from the ranked table, narratives, and the
  "Top Threat" KPI; shown in a dedicated "Uncategorized Reports" section.
- **Student & staff emails** — excluded from the ranked threats; its own short
  section with a "report it anyway" nudge.
- **Newsletter** — the "What Campus Is Seeing" mix is named-threats-only; `Other`
  gets its own block.
- **Dashboard** — the chart and Full Breakdown table show named threats only;
  `Other` appears in its own card.

Totals still count every reported message, so percentages remain honest.

**Related fix:** the four newer categories had no dedicated guidance text and were
silently showing the generic "Other" description. They now have proper
descriptions, so the client-facing narratives read correctly.

---

## 7. Deployment fix (the import error)

**Symptom:** the website showed "Timed out waiting for this upload."

**Root cause (from CloudWatch):** `Runtime.ImportModuleError: No module named
'lambda_function'`. The Lambda handler expects `lambda_function.py` at the **root**
of the deployment zip, but the zip deployed from CloudShell had the files nested
in a folder (and was a stale build). It failed on startup in ~90 ms — a packaging
problem, not a code or speed problem.

**Fix:** rebuild the zip with all `.py` files at the root and redeploy, plus apply
the memory bump. Key lesson: the zip is built locally but deployed from CloudShell,
so the correct file has to be uploaded to CloudShell before `update-function-code`.

**Deploy sequence that works:**
```bash
aws lambda update-function-code   --function-name security411-demo1 --zip-file fileb://security411-ui.zip --region us-east-1
aws lambda wait function-updated  --function-name security411-demo1 --region us-east-1
aws lambda update-function-configuration --function-name security411-demo1 --memory-size 2048 --region us-east-1
```

---

## 8. How the automation actually works (clarification)

The "drop a file in a bucket and it processes automatically" behavior the client
wanted **already exists**: an S3 `ObjectCreated` event on the source bucket
triggers the Lambda for that exact object, and outputs are written to the drafts
bucket with no human step. The website is just a convenience uploader on the same
bucket. **CloudShell is only for pushing code updates** (a developer task), not
for daily use.

---

## 9. Tooling and documentation produced

- `sample_uncategorized.py` — local analysis tool to find uncategorized messages
  and candidate keywords (does not touch AWS).
- `SECURITY411_EXPLAINED.md` — plain-language explainer with elevator pitches.
- `SOLUTION_OVERVIEW.md` — architecture reference.
- `PROJECT_SUMMARY_AND_EXPANSION_GUIDE.md` — status + step-by-step category
  expansion guide.
- `README.md` — GitHub entry point.
- `DEVELOPMENT_SUMMARY.md` — this file.

All code and docs were committed and pushed to `github.com/SMalaty23/security411`.

---

## 10. Current limitations and recommended next steps

**Limitations (be upfront about these):**
- ~46% of messages remain `Other`, mostly deliberate evasion and image-only spam.
- The demo website is open (no login) and served over `http` (no HTTPS).
- The tool categorizes messages **already labeled** as phishing; it is not a spam
  filter that decides what is phishing in the first place.

**Recommended next steps for a production/client rollout:**
1. **Add authentication** to the upload page and results (currently public by link).
2. **Custom domain + HTTPS** via CloudFront + ACM + Route 53, so the site is a
   clean, secure address (e.g., `https://security411.<domain>`) instead of the raw
   S3 URL. This also removes the "how do I find the site again" problem — bookmark
   a real domain.
3. **Streamline deployment** — a one-command build+deploy script, or wire updates
   through the CloudFormation stack, so future updates skip the manual zip upload.
4. **Continue expanding categories** using `sample_uncategorized.py` as new spam
   patterns appear.

---

## 11. Quick facts

- Language/runtime: Python 3.12 on AWS Lambda (serverless).
- Categories: 24 (23 named + Other) + structural image/obfuscation detection.
- Coverage on real data: `Other` reduced from 74.9% to 46.6%.
- Classification speed: ~15.6s → ~5.6s (Aho-Corasick), 0 result changes.
- Lambda memory: 2048 MB; limits: 100 MB / 50,000 rows.
- No external AI/model dependency; fully deterministic.
- Repo: `github.com/SMalaty23/security411`.
