# Security 411 — Explained (so you can explain it to someone else)

This document is written in plain language. You can read it top to bottom, or
jump to the **Talking Points** and **Elevator Pitches** at the end if you just
need to explain it quickly.

---

## The one-sentence version

> **Security 411 takes a file of phishing emails that people reported, sorts
> them into threat categories automatically, and produces ready-to-send
> awareness messages and a live dashboard — with no manual writing and no AI
> service involved.**

---

## 1. The problem it solves

Organizations (in this case, Hartnell College) ask people to report suspicious
emails. That creates a pile of reported messages. But a pile of raw reports is
not useful on its own. Someone still has to:

- read through them,
- figure out what *kinds* of scams are hitting people,
- write up a summary for leadership,
- and send awareness reminders to students and staff.

That is slow, repetitive, and easy to fall behind on. **Security 411 does all of
that automatically, every time you upload a new batch of reports.**

---

## 2. What it actually does

You give it one file. It gives you back five finished things:

1. **Executive Summary** — a ranked table of the top threats, for leadership.
2. **Student Email** — an awareness message written for students.
3. **Staff & Faculty Email** — the same idea, framed for employees.
4. **Newsletter Clip** — a short "IT alert" blurb for a newsletter.
5. **Category Stats (CSV)** — the raw numbers behind everything.

Plus a **live dashboard** web page that shows the breakdown of threat categories
as a chart.

All of it is generated in seconds and saved automatically.

---

## 3. How it works (the simple version)

Think of it like an **automated mailroom**:

1. **Drop off the mail.** You open the Security 411 website and upload a file of
   reported emails (a spreadsheet-style `.csv` or `.jsonl` file). Each row is one
   reported message plus a label saying it was flagged as phishing/spam.

2. **The bell rings.** The moment your file lands in storage, it automatically
   "rings a bell" that starts the processing program. Nobody has to press a
   button.

3. **Sorting.** The program reads every reported message and sorts each one into
   a category — like "Gift Card Scam," "Credential Phishing," "Fake Invoice,"
   "Package Delivery," and so on. It currently knows **24 categories**.

4. **Writing the reports.** It counts up the categories and writes the summary,
   the emails, and the newsletter blurb from those counts. The wording is
   **fixed and predictable** — the same input always produces the same output.

5. **Filing the results.** All five outputs are saved to a results folder, each
   run in its own dated folder so nothing ever overwrites anything.

6. **Cleanup.** Once the results are safely saved, the original uploaded file is
   deleted, so the "inbox" stays empty and clean.

7. **Display.** The website shows the finished results and updates the dashboard
   chart.

That's the whole loop: **upload → auto-start → sort → write → save → clean up →
display.**

---

## 4. The most important design choice: no AI model

A natural question is *"does it use ChatGPT or some AI to read the emails?"*
**No — and that's on purpose.**

Instead of an AI model, Security 411 uses a **rules list**: a maintained set of
tell-tale phrases for each scam type. For example, if a message says "send me
Apple gift card codes," that's a **Gift Card Scam**. If it says "your password
expires today, click to verify," that's **Credential Phishing**.

Why this was chosen:

- **It's free.** No per-message charges from an AI service.
- **It's fast.** It processes tens of thousands of messages in seconds.
- **It's predictable.** The same file always gives the same answer, which matters
  for reports leadership will trust.
- **It's private.** The email content never leaves your own AWS account or gets
  sent to any outside company.
- **Practical reason:** the AI-service route (AWS Bedrock) kept getting blocked by
  account permissions, so a self-contained approach was the reliable path.

There's also one smart extra: a lot of spam hides its real message **inside an
image** and fills the text with random book paragraphs to fool filters. Security
411 detects those by spotting the image data itself, and files them under
"Image-Based/Obfuscated Spam" instead of leaving them unsorted.

---

## 5. How well the sorting works (real numbers)

Tested on a real dataset of **22,415 reported phishing messages**:

- At first, about **75% of messages** landed in "Other/Uncategorized" (unsorted).
- After building out the categories and the image detector, that dropped to about
  **47%** — the unsorted pile was nearly cut in half.

**Why isn't it closer to zero?** Because a big share of real spam is written
specifically to dodge any word-matching system:

- letters broken up with spaces or junk (`P o w e r  E n l a r g e`),
- numbers swapping for letters (`repl1ca` instead of `replica`),
- messages that are just an image plus random novel text.

These can't be sorted reliably by phrases without causing wrong guesses, so they
honestly stay in "Other." The summary always reports that percentage, so whoever
reads it knows how much is still unsorted.

---

## 6. Where it lives (the AWS pieces, in plain terms)

Everything runs on Amazon Web Services (AWS) using "serverless" parts, meaning
there's no server to maintain and you only pay when it runs.

| Piece | Plain-language role |
|-------|--------------------|
| **Source bucket** | The inbox where your uploaded file lands. Emptied after each run. |
| **Processing function (Lambda)** | The worker that reads, sorts, and writes everything. Runs only when triggered. |
| **Drafts bucket** | The filing cabinet where all generated results are stored. |
| **Website bucket** | Holds the web pages (upload page + dashboard) that people see. |
| **Setup bucket** | Only used during installation/updates. Not needed day to day. |

*("Bucket" is just AWS's word for a storage folder. "Lambda" is a small program
that runs on demand and then stops.)*

---

## 7. What it costs

At this scale, essentially **pennies**. You are only charged when a file is
processed and for the small amount of storage used. There's no always-on server
running up a bill. Processing a batch is a few seconds of compute.

---

## 8. Security and privacy notes (be honest about these)

- The email content **stays inside your own AWS account** and is not sent to any
  third-party AI or company.
- The uploaded file is **deleted right after processing**.
- **Current limitation for a real rollout:** to keep the demo simple, the upload
  page and results are publicly reachable by anyone who has the link, and the
  website address uses `http` (not secure `https`). For production use at a
  college, you'd want to add a login and a secure custom web address (this is a
  known, planned improvement, not a surprise).

---

## 9. How you use it day to day

1. Go to the Security 411 website (bookmark it — see below).
2. Upload the latest file of reported phishing emails.
3. Wait a few seconds.
4. Read/download the summary, the emails, and the newsletter clip; view the
   dashboard.

**"How do I get back to the site after closing it?"** The site doesn't go away
when you close the browser — it's always at the same web address. Just
**bookmark that address**. If you ever lose it, it's listed in the AWS
CloudFormation stack under the **Outputs** tab as `WebsiteURL`. For a nicer,
secure address like `https://security411.yourdomain.com`, a custom domain can be
added later.

---

## 10. Known limits / honest caveats

- Some deliberately-disguised spam stays in "Other" (see Section 5).
- The demo site is open (no login) and uses `http` — fine for a demo, needs
  hardening for production.
- It sorts messages that are **already labeled** as phishing; it is not a spam
  filter that decides what is or isn't phishing in the first place.
- Category accuracy depends on the phrase list, which is easy to expand as new
  scams appear.

---

## Talking Points (quick reference)

- **What is it?** An automated tool that turns reported phishing emails into
  ready-to-send awareness content and a threat dashboard.
- **Who is it for?** A college/organization IT or security-awareness team.
- **What's the value?** It removes the manual work of reading reports, summarizing
  trends, and writing awareness emails.
- **Does it use AI?** No. It uses a maintained list of scam phrases plus an
  image-spam detector. That makes it free, fast, private, and predictable.
- **Where does the data go?** Nowhere external — it stays in your own AWS account
  and the upload is deleted after processing.
- **What does it cost?** Pennies; it only runs when you upload a file.
- **How good is the sorting?** It correctly categorized just over half of a real
  22,000-message spam set; the rest is deliberately disguised spam that no
  phrase-based system can safely label.
- **What's next?** Add a login and a secure custom web address for real-world use.

---

## Elevator pitches (pick one)

**30 seconds:**
> "People report phishing emails, and those reports just pile up. Security 411
> takes that pile, automatically sorts every message into threat categories, and
> writes the summary, the awareness emails, and a newsletter blurb for you — in
> seconds. It runs on AWS, costs pennies, and doesn't use any AI service, so the
> email data never leaves our account."

**2 minutes:**
> "At Hartnell, we ask people to report suspicious emails, which gives us a big
> pile of reported messages. The problem is turning that into something useful —
> someone has to read them, figure out what scams are trending, summarize it for
> leadership, and send reminders to students and staff. Security 411 automates all
> of that. You upload one file of reported emails to a simple website. The moment
> it lands, a small program automatically starts, reads every message, and sorts
> each into one of 24 threat categories using a maintained list of scam phrases —
> no AI service, so it's free, fast, and private. It even detects image-based spam
> that tries to hide from word matching. Then it writes five finished outputs — an
> executive summary, a student email, a staff email, a newsletter clip, and a
> stats file — and updates a live dashboard, all in a few seconds. On a real
> 22,000-message test set it sorted more than half automatically; the rest is spam
> that's deliberately disguised to dodge any keyword system, and we report that
> honestly. It all runs serverless on AWS for pennies. The next step for
> production would be adding a login and a secure custom web address."
