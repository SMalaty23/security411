# Security 411 — Project Summary, Solution Explained, and Category Expansion Guide

This single document answers three things:

1. **Where the project stands today** (what has been built and decided).
2. **How the solution works**, explained in plain language.
3. **How to expand the "Other/Uncategorized" bucket** so more reported
   messages get a real category — with a repeatable, tested process.

---

## Part 1 — Where the project stands today

### What Security 411 is
A serverless AWS pipeline that turns a file of **already-reported phishing/spam
messages** into ready-to-send awareness content: an executive summary, a student
email, a staff email, a newsletter, and a category statistics CSV. It runs on a
schedule of "whenever a file is uploaded" and produces polished HTML output
without anyone writing it by hand.

> **Latest coverage:** against the real `training_set.csv` (22,415 phishing rows),
> `Other/Uncategorized` was reduced from **74.9% to 46.6%** by adding categories
> and a structural detector for image/obfuscated spam. See Part 3 for details.

### Key decisions already made
- **No LLM / no Bedrock.** All categorization and all narrative text is generated
  locally from maintained rules and category counts. This was chosen after
  repeated AWS Marketplace/permission failures with Bedrock, and because local
  rules are faster, free, and fully deterministic.
- **Rule-based classifier with 24 categories** (23 named + `Other/Uncategorized`),
  plus a **structural detector** for image-payload / obfuscated spam.
- **Deterministic summaries** — the same input always produces the same wording.
- **Immutable per-run outputs** — every run writes to its own `runs/<run-id>/…`
  prefix so concurrent runs never overwrite each other.
- **Three runtime buckets are required**: source (uploads), drafts (outputs),
  website (static UI). A setup bucket is deployment-only and optional afterward.
- **Input limits raised** to 100 MB and 50,000 rows.

### Verified against real data (`training_set.csv`)
- 71,232,930 bytes, 46,952 total rows, 22,415 labelled phishing.
- Category coverage before expansion: **5,630 categorized / 16,785 Other (74.9%)**.
- After expansion: **Other reduced to 10,452 (46.6%)** — the uncategorized bucket
  was nearly halved. The remaining Other is dominated by deliberate evasion
  (letter/space-obfuscated spam) and image-only messages padded with random novel
  text, which keyword rules cannot reliably classify. See Part 3.

### Files that make up the maintained solution
```
security411-ui/
  template.yaml                     CloudFormation/SAM stack
  one_time_setup.sh                 first-time deployment helper
  src/
    lambda_function.py              orchestrates the whole pipeline
    scam_classifier.py              the 22-category rule engine  <-- edit to expand
    category_guidance.py            per-category advice text
    executive_summary_template.py   HTML for the executive summary
    audience_email_template.py      HTML for student/staff emails
    newsletter_template.py          HTML for the newsletter
  website_deploy/                   static upload + results + dashboard pages
sample_uncategorized.py             local tool to find uncategorized messages
security411-ui.zip                  packaged Lambda code (rebuilt this session)
```

### Still open (bucket cleanup — separate task)
Deleting duplicate S3 buckets is paused until you paste the CloudShell inventory
(buckets, live Lambda env, active CloudFormation stacks). Nothing will be deleted
without that inventory and your explicit per-bucket confirmation.

---

## Part 2 — How the solution works (plain language)

Think of it as an assembly line with four S3 buckets and one Lambda function.

1. **Upload (Source bucket).** An admin opens the website and uploads a CSV or
   JSONL file of reported messages. Each row has a label (e.g. `phishing`,
   `spam`, `1`, `true`, `yes`) and the message text. The browser drops that file
   into the **source bucket**.

2. **Trigger.** The moment the file lands, S3 fires an event that invokes the
   **Lambda function** for that exact uploaded object. It never mixes two
   different uploads together.

3. **Read + validate.** Lambda reads the file (rejecting anything over 100 MB or
   50,000 rows) and keeps only the rows labelled as phishing/spam.

4. **Classify locally.** Every kept message is run through `scam_classifier.py`.
   It scans the message for known scam phrases and assigns one of 21 named
   categories (Gift Card Scam, Credential Phishing, Invoice/Wire Fraud, and so
   on). Anything that matches nothing becomes `Other/Uncategorized`.

5. **Summarize deterministically.** Lambda counts the categories and writes a
   short narrative from those counts — e.g. "Credential Phishing was the leading
   threat with X reports (Y%)." No AI, no randomness; same input, same words.

6. **Render outputs (Drafts bucket).** Lambda produces five artifacts and writes
   them to an immutable, run-specific folder:
   ```
   runs/<run-id>/executive-summary.html
   runs/<run-id>/student-email.html
   runs/<run-id>/staff-email.html
   runs/<run-id>/newsletter.html
   runs/<run-id>/category-stats.csv
   runs/<run-id>/manifest.json
   runs/latest.json          (pointer the dashboard reads)
   ```

7. **Clean up.** Only after the outputs are safely written, Lambda deletes the
   processed upload from the source bucket, so the source stays empty and
   transient.

8. **Display (Website bucket).** The static website hosts the upload page, the
   results page, and a dashboard that reads `runs/latest.json` and shows the
   category breakdown and links to the generated content.

**The setup bucket** only holds deployment artifacts (packaged code/config). It
is used while deploying or updating the stack and is not needed at runtime.

That is the entire flow: **upload → trigger → classify → summarize → render →
clean up → display.** No model, no manual writing, fully repeatable.

---

## Part 3 — How to expand the "Other/Uncategorized" bucket

The classifier only assigns a category when a message contains a known phrase.
Everything else falls into `Other`. To shrink `Other`, you look at what real
uncategorized messages actually say, then add those phrases to the right
category. This section gives you the exact, repeatable loop.

### Why you need the helper tool
The Lambda outputs only category **counts**, not the messages themselves, so you
cannot tell *what* is in `Other` from the run results. The included
`sample_uncategorized.py` solves this: it runs the exact same classifier locally
against a labelled file and shows you the real uncategorized messages plus the
most common phrases in them.

### Step 1 — See what is uncategorized
From the project root:
```powershell
python sample_uncategorized.py "C:\path\to\training_set.csv" --top 25
```
This prints the `Other` percentage, writes every uncategorized message to
`other_samples.csv`, and lists the most frequent one- and two-word phrases in
`Other`. Those frequent phrases are your candidate keywords.

### Step 2 — Confirm what the messages really are
Open `other_samples.csv` and read a sample of the messages behind the top
phrases. Confirm the theme before adding anything. (Example from this project:
the top cluster was a fake "CNN Daily Top 10 / CNN Alerts" news-link lure, and
the next was pirated Adobe/Microsoft software spam.)

### Step 3 — Add the phrases to `scam_classifier.py`
Open `security411-ui/src/scam_classifier.py`.

**To strengthen an existing category**, add phrases to that category's keyword
tuple. Example (health/pharmacy):
```python
(CAT_HEALTH, (
    ... existing keywords ...,
    "anatrim", "hoodia", "phentermine", "no prescription needed",
)),
```

**To add a brand-new category**, do all three of these:
1. Add a constant near the other `CAT_` definitions:
   ```python
   CAT_NEWS_LURE = "News/Media Alert Lure"
   ```
2. Add it to the `ALL_CATEGORIES` list (put it just before `CAT_OTHER`).
3. Add a rule tuple to `_RULES`:
   ```python
   (CAT_NEWS_LURE, (
       "cnn.com daily top", "daily top 10", "cnn alerts",
       "you have to see this incredible video", "top videos and stories",
   )),
   ```

**Ordering rule:** `_RULES` is checked top to bottom, so put more specific
categories (payment, impersonation) higher and broad ones lower. `Other` is only
used when nothing matches.

**Keyword rule:** prefer multi-word phrases ("adobe creative suite") over single
generic words ("software"). Because every input row is already a confirmed
report, false positives are low-risk, but specific phrases still keep categories
meaningful.

### Step 4 — Test the classifier
The classifier has a built-in self-test. Run it:
```powershell
python security411-ui/src/scam_classifier.py
```
You should see `N/N classifier checks passed.` Add your own line to the `tests`
list at the bottom of the file when you introduce a new category, so it is
covered going forward. Example:
```python
("CNN.com Daily Top 10 - top videos and stories", CAT_NEWS_LURE),
```

### Step 5 — Re-measure
Run the sampler again and confirm `Other` dropped:
```powershell
python sample_uncategorized.py "C:\path\to\training_set.csv" --top 15
```

### Step 6 — Repackage and redeploy
The Lambda runs the packaged code, not your local file, so redeploy after edits.

Rebuild the zip (from the project root):
```powershell
Remove-Item security411-ui.zip -ErrorAction SilentlyContinue
Compress-Archive -Path "security411-ui\src\*.py" -DestinationPath security411-ui.zip
```
Then update the function (in AWS CloudShell, or locally if the AWS CLI is
configured with credentials):
```bash
aws lambda update-function-code \
  --function-name security411-demo1 \
  --zip-file fileb://security411-ui.zip \
  --region us-east-1
```
Upload the next report file and the new categories will appear in the outputs
and dashboard.

### What was already done (proof the loop works)
Using exactly the steps above against `training_set.csv`, `Other` fell from
**74.9% → 46.6%** and all self-tests still pass. Changes made:

New categories added:
- **News/Media Alert Lure** — fake "CNN Daily Top 10 / CNN Alerts" video links.
- **Pirated/OEM Software Spam** — Adobe/Microsoft/"retail price" software spam.
- **Survey/Rewards Scam** — "rewards program", "product test panel", paid surveys.
- **Image-Based/Obfuscated Spam** — see the structural detector below.

Existing categories strengthened:
- **Credential Phishing** — fake mail "quarantine notification / held messages"
  and "update your payment / avoid service interruption" (fake Amazon Prime).
- **Adult/Dating Spam** — enhancement-product wording (enlarge, VPXL, Maxdik).
- **Health/Pharmacy Spam** — anatrim, hoodia, controlled-substance names, and the
  "think about your health & personal life" lure template.
- **Counterfeit/Retail Scam** — "best replicas of", swiss/designer replica wording.

### The structural detector (beyond keywords)
A lot of spam carries its real message inside an **image** and pads the text with
random novel excerpts to fool filters. Those have no usable keyword. After all
keyword rules fail, `classify()` calls `_looks_like_image_spam()`, which flags a
message as **Image-Based/Obfuscated Spam** when it finds a base64 image header
(JPEG/PNG/GIF), a `Content-Type: image/...` part, an attached image filename
(`name="x.gif"`), or a `content-id`/`base64` marker next to a long base64 blob.
These signatures effectively never appear in normal typed text, so precision
stays high. This single detector moved coverage more than any keyword batch.

### Honest limits of keyword expansion
The remaining ~46% of `Other` is dominated by patterns keyword rules cannot
safely classify:
- **Space-fragment evasion**, e.g. `Po cwb we hq rEn zu lar fi ge` (meant to read
  "Power Enlarge") — random 2-3 letter fragments break every phrase.
- **Leetspeak evasion**, e.g. `repl1cas`, `rep1!c@` for "replica".
- **Novel-text padding** — long random book excerpts (the his/her/she/said word
  cluster) attached to an image or link.
- **Long free-form narratives** — romance / advance-fee stories with no shared phrase.

Defeating these needs de-obfuscation (de-spacing, leet normalization), which is
fragile and raises false positives, so it was intentionally not added. A steadily
shrinking `Other` is the realistic goal, not zero. The executive summary already
reports the `Other` percentage so admins know how much remains to review.
