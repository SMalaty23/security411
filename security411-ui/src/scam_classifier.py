"""
Rule-based category classifier for messages already labelled as phishing.

The classifier preserves the original labels and public ``classify``/
``classify_batch`` APIs, while adding categories needed by the mixed historical
spam corpus and higher-education reports. Rules are ordered from the most
specific payment and impersonation patterns to broader social-engineering
patterns. Campus-specific wording is included so common higher-education scams
are categorized without any external model dependency.
"""

from __future__ import annotations

import html
import re

# Category constants are used as display labels and dictionary keys throughout
# the Lambda, templates, dashboard, and Bedrock prompt. Keep them stable.
CAT_BEC = "Executive/CEO Impersonation (BEC)"
CAT_GIFT_CARD = "Gift Card Scam"
CAT_INVOICE = "Invoice/Wire Fraud"
CAT_CREDENTIAL = "Credential Phishing"
CAT_PRIZE = "Prize/Lottery"
CAT_ADVANCE_FEE = "Advance-Fee/Inheritance"
CAT_TECH_SUPPORT = "Tech Support"
CAT_JOB = "Job/Employment"
CAT_PACKAGE = "Package Delivery"
CAT_VOICEMAIL = "Fake Voicemail"
CAT_ESIGN = "Fake E-Signature"
CAT_BANKING = "Banking Impersonation"
CAT_ROMANCE = "Romance"
CAT_CRYPTO = "Crypto/Investment"
CAT_CREDIT = "Credit/Debt Relief"
CAT_HEALTH = "Health/Pharmacy Spam"
CAT_COUNTERFEIT = "Counterfeit/Retail Scam"
CAT_ADULT = "Adult/Dating Spam"
CAT_MALWARE = "Malicious Attachment/Download"
CAT_OTHER = "Other/Uncategorized"

ALL_CATEGORIES = [
    CAT_BEC,
    CAT_GIFT_CARD,
    CAT_INVOICE,
    CAT_CREDENTIAL,
    CAT_PRIZE,
    CAT_ADVANCE_FEE,
    CAT_TECH_SUPPORT,
    CAT_JOB,
    CAT_PACKAGE,
    CAT_VOICEMAIL,
    CAT_ESIGN,
    CAT_BANKING,
    CAT_ROMANCE,
    CAT_CRYPTO,
    CAT_CREDIT,
    CAT_HEALTH,
    CAT_COUNTERFEIT,
    CAT_ADULT,
    CAT_MALWARE,
    CAT_OTHER,
]

# More-specific categories must come first. Keywords are deliberately phrases
# rather than generic single words so expanding coverage does not dramatically
# increase false positives.
_RULES: list[tuple[str, tuple[str, ...]]] = [
    (CAT_GIFT_CARD, (
        "gift card", "gift cards", "itunes card", "apple gift", "google play card",
        "amazon gift", "steam card", "steam wallet", "ebay gift", "best buy gift",
        "prepaid card", "reloadable card", "buy cards", "purchase cards",
        "send me the codes", "send the card codes", "scratch off the back",
        "photo of the back of the card", "redeem card",
    )),
    (CAT_BEC, (
        "this is the ceo", "this is your ceo", "message from the ceo",
        "message from the president", "message from the chancellor",
        "on behalf of the director", "on behalf of the dean",
        "on behalf of the president", "executive request", "ceo request",
        "urgent transfer", "confidential transfer", "wire the funds",
        "wire funds immediately", "are you available right now",
        "are you available to help", "can you handle a confidential task",
        "keep this confidential", "do not discuss this request",
        "do not tell anyone about this", "i am currently in a meeting",
        "i need you to make a purchase", "reply with your cell number",
    )),
    (CAT_INVOICE, (
        "invoice attached", "invoice payment", "unpaid invoice", "overdue invoice",
        "overdue payment", "outstanding balance", "wire payment", "ach transfer",
        "bank transfer", "payment due", "payment remittance", "purchase order",
        "vendor payment", "billing department", "accounts payable",
        "direct deposit change", "change my direct deposit", "payroll update",
        "payroll account", "payroll portal", "salary payment", "employee self service",
        "new banking information", "updated bank details", "update vendor details",
        "w-2 attached", "w2 form", "tax document", "irs tax refund",
        "tax refund pending", "tax return notification", "payment confirmation",
        "payment has been made", "purchase id", "order has been processed",
        "transaction to show in your account", "renewal description",
        "attached invoice file", "receipt attached", "billing statement",
    )),
    (CAT_TECH_SUPPORT, (
        "tech support", "technical support", "microsoft support", "apple support",
        "virus detected", "malware detected", "security threat detected",
        "computer is infected", "device is infected", "pc is infected",
        "windows defender alert", "call our toll-free", "call support immediately",
        "remote access to your computer", "install teamviewer", "install anydesk",
        "geek squad", "best buy geek", "mcafee renewal", "norton renewal",
        "antivirus renewal", "support subscription renewal", "computer protection plan",
        "firewall has expired", "license has expired",
    )),
    (CAT_PACKAGE, (
        "package delivery", "delivery attempt", "failed delivery", "missed delivery",
        "your package", "your parcel", "shipment on hold", "tracking number",
        "fedex delivery", "ups delivery", "usps delivery", "dhl delivery",
        "customs fee", "delivery fee", "redelivery fee", "reschedule delivery",
        "unable to deliver", "incorrect delivery address", "confirm shipping address",
        "package is being held", "mail room notification",
    )),
    (CAT_VOICEMAIL, (
        "new voicemail", "you have a voicemail", "voicemail notification",
        "voice message", "missed call notification", "audio message", "voice note",
        "listen to your message", "play voicemail", "voicemail attachment",
        "unheard voicemail", "new voice recording", "mensagem de voz",
        "whatsapp voice message", "whatsapp audio message",
    )),
    (CAT_ESIGN, (
        "docusign", "adobe sign", "dropbox sign", "hellosign", "e-signature",
        "esignature", "electronic signature", "sign the document",
        "document for signature", "awaiting your signature", "signature required",
        "review and sign", "secure document review", "shared document for review",
        "contract awaiting signature",
    )),
    (CAT_CREDIT, (
        "credit repair", "credit report", "bad credit", "credit consultation",
        "credit counselor", "credit score", "credit bureaus", "debt consolidation",
        "debt relief program", "mortgage services", "mortgage payment",
        "loan modification", "lower your interest rate", "payday loan",
        "student debt relief", "student loan forgiveness", "loan discharge",
        "debt cancellation program", "federal student aid relief",
    )),
    (CAT_BANKING, (
        "bankmobile", "financial aid refund", "financial aid disbursement",
        "refund selection kit", "refund preference", "student refund",
        "tuition refund", "bursar refund", "disbursement pending",
        "pell grant disbursement", "refund account", "bank of america", "chase bank",
        "wells fargo", "citibank", "capital one", "suntrust bank", "bb&t",
        "truist bank", "hsbc bank", "barclays bank", "regions bank",
        "credit union alert", "banking alert", "fraud alert",
        "online access limitation", "online banking limitation",
        "account suspended by your bank", "bank account locked",
        "unusual banking activity", "suspicious transaction",
        "verify your bank account", "confirm your banking identity", "debit card blocked",
        "card has been blocked", "unauthorized card transaction",
    )),
    (CAT_CREDENTIAL, (
        "verify your email", "confirm your email", "update your password",
        "reset your password", "password expired", "password expires today",
        "account verification", "login attempt", "unusual sign-in", "sign in to continue",
        "click here to verify", "validate your account", "account will be disabled",
        "account will be deactivated", "mailbox will be disabled", "mailbox is full",
        "mailbox storage", "email storage quota", "webmail account", "outlook account",
        "outlook mailbox", "office 365 account", "microsoft 365 account",
        "google account", "apple id", "your credentials", "multi-factor authentication",
        "mfa verification", "mfa reset", "duo push", "duo authentication",
        "canvas login", "canvas account", "student portal", "myhartnell",
        "onedrive document", "sharepoint document", "scan the qr code to sign in",
        "scan qr code to verify", "qr code verification", "authentication qr code",
        "help desk support team", "unknown ip address", "unknown ip",
        "email settings last warning", "server message", "cancel request",
        "verify your e-mail account", "email will be automatically disabled",
        "account was recently signed in", "online access agreement",
    )),
    (CAT_PRIZE, (
        "you have won", "you've won", "you are a winner", "lottery winner",
        "winning notification", "claim your prize", "claim your reward",
        "sweepstakes winner", "jackpot winner", "lucky winner", "cash prize",
        "award notification", "selected for a reward", "promotional drawing",
        "free vacation", "free cruise",
    )),
    (CAT_ADVANCE_FEE, (
        "inheritance", "next of kin", "unclaimed estate", "deceased client",
        "million dollars", "million usd", "nigerian prince", "barrister",
        "foreign diplomat", "i am the son of", "i am the daughter of",
        "substantial sum", "confidential business proposal", "mutual benefit",
        "advance fee", "upfront fee", "processing fee to release",
        "release the funds", "release your funds", "emergency education grant",
        "emergency grant", "student grant", "education grant", "eap grant",
        "education assistance program", "scholarship processing fee",
        "pay a fee for your scholarship", "scholarship funds waiting",
        "grant funds waiting", "grant disbursement fee", "tuition assistance award",
        "scholarship application fee", "education assistance award",
    )),
    (CAT_JOB, (
        "job offer", "employment offer", "work from home", "work-from-home",
        "remote position", "remote job", "hiring now", "we are hiring",
        "job opportunity", "career opportunity", "part-time job", "part time job",
        "paid internship", "campus internship", "student internship",
        "internship opportunity", "campus job", "student employment",
        "research assistant position", "mystery shopper", "secret shopper",
        "personal assistant position", "administrative assistant needed",
        "flexible hours", "no experience needed", "earn from home",
        "make money from home", "receive a check for equipment",
        "check to purchase equipment", "mobile deposit this check",
        "buy office equipment", "reshipping job", "package forwarding job",
        "interview on telegram", "interview via whatsapp", "application form for this position",
        "notification about the vacancy", "welcome you in our team",
        "employment application form", "vacancy available",
    )),
    (CAT_HEALTH, (
        "online pharmacy", "canadian pharmacy", "web pharmacy", "internet pharmacy",
        "online drugstore", "licensed pharmacy", "generic drugs", "generic medication",
        "prescription filled", "prescriptions filled", "pharmaceutical products",
        "buy medications", "cheap medications", "viagra", "sildenafil", "cialis",
        "levitra", "male enhancement", "penis enlargement", "impotence medication",
        "weight loss product", "weight loss pills", "lose weight", "flesh loss product",
        "diet pills", "pharmacy online", "drugstore prices", "pills x 100mg",
        "pills x 50mg", "health supplement", "enhancement pills",
    )),
    (CAT_COUNTERFEIT, (
        "replica watch", "replica watches", "replica rolex", "rolex replica",
        "omega replica", "replica pens", "replica bags", "luxury replica",
        "replica classics", "high quality replica", "counterfeit merchandise",
        "fake designer", "wholesale rolex", "same quality at lower price",
        "cheap luxury gifts", "discount luxury watches",
    )),
    (CAT_ADULT, (
        "adult movies", "adult video", "adult website", "nude photos", "nudes",
        "sex dating", "dating for sex", "hot singles", "meet local singles",
        "explicit photos", "private photos", "webcam girls", "lonely women",
        "lonely men", "your dream girl", "sensual experience", "vibrator ring",
        "larger male organ", "male organ", "passionate night",
    )),
    (CAT_MALWARE, (
        "download attached", "download attachment", "open the attachment",
        "see attached file", "enable macros", "enable content to view",
        "click here to download", "software download", "download dreamweaver",
        "cracked software", "pirated software", "download our movies",
        "install the attached", "attached executable", "attached html file",
        "download the invoice file", "download invoice file",
    )),
    (CAT_ROMANCE, (
        "i am in love with you", "you are my soulmate", "dating site",
        "meet singles", "military officer deployed", "deployed overseas",
        "serving abroad", "romantic relationship", "emergency funds for travel",
        "stranded overseas", "beautiful lady", "handsome man", "chat with me on whatsapp",
        "move our conversation to whatsapp", "cannot meet in person",
        "money for a plane ticket", "money for medical treatment",
    )),
    (CAT_CRYPTO, (
        "bitcoin investment", "cryptocurrency investment", "crypto investment",
        "ethereum investment", "dogecoin investment", "invest in bitcoin",
        "investment opportunity", "trading platform", "guaranteed returns",
        "guaranteed profit", "double your money", "passive income opportunity",
        "forex trading", "binary options", "nft investment", "blockchain opportunity",
        "walletconnect", "connect your wallet", "wallet recovery", "seed phrase",
        "private key", "crypto recovery", "send bitcoin", "pay in bitcoin",
        "i recorded you on your webcam", "compromising video", "adult website footage",
        "leak the video to your contacts", "your computer was hacked",
        "investors watchlist", "investor alert", "strong buy", "stock alert",
        "penny stock", "stock symbol", "target price", "trading alert",
        "market opportunity", "investment newsletter", "stock recommendation",
    )),
]

# Flatten once for a small, predictable hot path. Longer phrases within a
# category are checked first; category priority remains defined by _RULES.
_ORDERED_RULES: list[tuple[str, str]] = [
    (keyword, category)
    for category, keywords in _RULES
    for keyword in sorted(set(keywords), key=len, reverse=True)
]

_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


def _normalise(text: str) -> str:
    """Normalize HTML and whitespace without changing scam-specific wording."""
    value = html.unescape(str(text))
    value = _TAG_RE.sub(" ", value)
    value = value.replace("’", "'").replace("‘", "'").replace("–", "-").replace("—", "-")
    return _SPACE_RE.sub(" ", value).strip().lower()


def classify(text: str) -> str:
    """Return one stable category label for a phishing message."""
    if not text:
        return CAT_OTHER

    # Subject and scam intent are normally near the beginning. Four thousand
    # normalized characters also covers common HTML wrappers and short replies.
    snippet = _normalise(text[:8000])[:4000]
    for keyword, category in _ORDERED_RULES:
        if keyword in snippet:
            return category
    return CAT_OTHER


def classify_batch(texts: list) -> list[str]:
    """Classify messages in order, returning one label per input item."""
    return [classify(text) for text in texts]


if __name__ == "__main__":
    tests = [
        ("Buy Apple gift cards and send the card codes.", CAT_GIFT_CARD),
        ("This is the president. Can you handle a confidential task?", CAT_BEC),
        ("The attached overdue invoice requires an ACH transfer.", CAT_INVOICE),
        ("Your BankMobile financial aid refund preference must be confirmed.", CAT_BANKING),
        ("Your Canvas password expires today. Complete MFA verification.", CAT_CREDENTIAL),
        ("Scan the QR code to sign in and keep your mailbox active.", CAT_CREDENTIAL),
        ("An emergency education grant is waiting. Pay a processing fee to release the funds.", CAT_ADVANCE_FEE),
        ("Student debt relief is approved after a loan discharge fee.", CAT_CREDIT),
        ("Paid campus internship: mobile deposit this check to purchase equipment.", CAT_JOB),
        ("Your FedEx delivery failed. Pay a redelivery fee.", CAT_PACKAGE),
        ("You have a new voicemail. Click to play voicemail.", CAT_VOICEMAIL),
        ("A DocuSign contract is awaiting your signature.", CAT_ESIGN),
        ("Windows Defender found malware. Call support immediately.", CAT_TECH_SUPPORT),
        ("You are a lottery winner. Claim your cash prize.", CAT_PRIZE),
        ("Connect your wallet for guaranteed crypto investment returns.", CAT_CRYPTO),
        ("Reminder that the department meeting starts tomorrow at ten.", CAT_OTHER),
        ("Your computer lab reservation is confirmed.", CAT_OTHER),
        ("Are you available for tomorrow's class discussion?", CAT_OTHER),
    ]

    failures = []
    for message, expected in tests:
        actual = classify(message)
        if actual != expected:
            failures.append((message, expected, actual))
    if failures:
        for message, expected, actual in failures:
            print(f"FAIL: {message!r}\n  expected={expected!r}\n  actual={actual!r}")
        raise SystemExit(1)
    print(f"{len(tests)}/{len(tests)} classifier checks passed.")
