"""
sample_uncategorized.py
-----------------------
Local helper for EXPANDING category coverage in Security 411.

The Lambda only writes category *counts*, so you cannot see which messages
landed in "Other/Uncategorized" from the run outputs. This script runs the
exact same classifier locally against a labelled CSV/JSONL file and:

  1. Writes every uncategorized phishing message to `other_samples.csv`
     so you can read real examples.
  2. Prints the most common words and two-word phrases inside the Other
     bucket, which are strong candidates for new keywords.

Nothing here touches AWS. It is a read-only local analysis tool.

USAGE (from the project root):
    python sample_uncategorized.py "C:\\path\\to\\training_set.csv"
    python sample_uncategorized.py "C:\\path\\to\\reports.jsonl" --top 40

Then read `other_samples.csv`, spot repeating scam wording, and add those
phrases to the matching category in security411-ui/src/scam_classifier.py.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from collections import Counter

# Make the Lambda's classifier importable without copying it.
SRC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "security411-ui", "src")
sys.path.insert(0, SRC_DIR)

from scam_classifier import classify, CAT_OTHER, _normalise  # noqa: E402

PHISHING_LABELS = {"phishing", "spam", "1", "true", "yes"}

# Common English words that never make useful scam keywords.
_STOPWORDS = {
    "the", "and", "you", "your", "for", "are", "with", "this", "that", "have",
    "from", "will", "not", "our", "can", "all", "has", "was", "but", "they",
    "please", "email", "account", "click", "here", "http", "https", "www",
    "com", "org", "net", "html", "www", "get", "out", "now", "any", "may",
    "who", "how", "why", "what", "when", "which", "been", "were", "would",
    "there", "their", "them", "then", "than", "into", "over", "also", "more",
    "some", "such", "only", "just", "like", "want", "need", "make", "made",
    "one", "two", "new", "use", "using", "used", "see", "via", "per", "amp",
}

_WORD_RE = re.compile(r"[a-z][a-z'\-]{2,}")


def _is_phishing(label: str) -> bool:
    return str(label).strip().lower() in PHISHING_LABELS


def _read_rows(path: str) -> list[str]:
    """Return the message text of every phishing-labelled row."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()

    if path.lower().endswith((".jsonl", ".ndjson")):
        return _read_jsonl(raw)
    return _read_csv(raw)


def _read_csv(raw: str) -> list[str]:
    reader = csv.reader(io.StringIO(raw))
    try:
        header = next(reader)
    except StopIteration:
        return []

    label_names = {"label", "class", "category", "spam", "is_phishing", "type"}
    text_names = {"text", "body", "message", "email", "content", "subject"}
    label_col = text_col = None
    for i, cell in enumerate(header):
        n = cell.strip().lower()
        if n in label_names:
            label_col = i
        if n in text_names:
            text_col = i

    if label_col is None and text_col is None:
        # No header: assume column 0 = label, column 1 = text.
        rows = [header]
        label_col, text_col = 0, 1
    else:
        rows = []
        label_col = 0 if label_col is None else label_col
        text_col = 1 if text_col is None else text_col

    texts: list[str] = []
    for row in rows + list(reader):
        if len(row) <= max(label_col, text_col):
            continue
        if _is_phishing(row[label_col]):
            texts.append(row[text_col])
    return texts


def _read_jsonl(raw: str) -> list[str]:
    label_keys = ["label", "Label", "class", "Class", "category", "spam", "is_phishing"]
    text_keys = ["text", "Text", "body", "Body", "message", "email", "content"]
    texts: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        label = next((obj[k] for k in label_keys if k in obj), None)
        text = next((obj[k] for k in text_keys if k in obj), None)
        if label is not None and text is not None and _is_phishing(str(label)):
            texts.append(str(text))
    return texts


def main() -> int:
    parser = argparse.ArgumentParser(description="Find uncategorized phishing messages.")
    parser.add_argument("path", help="Path to a labelled CSV or JSONL file.")
    parser.add_argument("--top", type=int, default=30, help="How many candidate keywords to show.")
    parser.add_argument("--out", default="other_samples.csv", help="Where to write Other examples.")
    args = parser.parse_args()

    if not os.path.exists(args.path):
        print(f"File not found: {args.path}")
        return 1

    texts = _read_rows(args.path)
    if not texts:
        print("No phishing-labelled rows were found.")
        return 1

    other_texts = [t for t in texts if classify(t) == CAT_OTHER]
    total = len(texts)
    other = len(other_texts)
    pct = round(other / total * 100, 1) if total else 0.0

    # Save the raw Other messages so you can read real wording.
    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["uncategorized_message"])
        for t in other_texts:
            writer.writerow([t])

    # Suggest candidate keywords from frequent words / two-word phrases.
    unigrams: Counter[str] = Counter()
    bigrams: Counter[str] = Counter()
    for t in other_texts:
        words = [w for w in _WORD_RE.findall(_normalise(t)) if w not in _STOPWORDS]
        unigrams.update(words)
        bigrams.update(f"{a} {b}" for a, b in zip(words, words[1:]))

    print(f"\nScanned {total:,} phishing rows.")
    print(f"Uncategorized (Other): {other:,} ({pct}%)")
    print(f"Wrote {other:,} example message(s) to {args.out}\n")

    print(f"Top {args.top} candidate two-word phrases in Other:")
    for phrase, count in bigrams.most_common(args.top):
        print(f"  {count:5d}  {phrase}")

    print(f"\nTop {args.top} candidate single words in Other:")
    for word, count in unigrams.most_common(args.top):
        print(f"  {count:5d}  {word}")

    print(
        "\nNext: open other_samples.csv, confirm what these messages really are, "
        "then add the confirmed phrases to the matching category in "
        "security411-ui/src/scam_classifier.py."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
