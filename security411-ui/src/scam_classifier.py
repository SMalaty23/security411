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
CAT_NEWS_LURE = "News/Media Alert Lure"
CAT_SOFTWARE = "Pirated/OEM Software Spam"
CAT_SURVEY = "Survey/Rewards Scam"
CAT_IMAGE = "Image-Based/Obfuscated Spam"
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
    CAT_NEWS_LURE,
    CAT_SOFTWARE,
    CAT_SURVEY,
    CAT_IMAGE,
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
        "quarantine notification", "prevented the delivery", "quarantined as spam",
        "messages were quarantined", "message quarantine", "email quarantine",
        "held in quarantine", "review and release", "release your messages",
        "pending messages", "held messages", "blocked messages", "review quarantined",
        "choose what happens to your", "messages with attachments to your",
        "incoming messages were", "restore your messages",
        "avoid interruption to your service", "update your payment information",
        "update payment method", "verify or update your payment",
        "confirm your payment details", "your subscription has",
        "renew your subscription", "membership has expired", "prime membership",
        "billing information could not", "payment could not be processed",
        "update your billing", "confirm your billing",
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
        "pills x 50mg", "health supplement", "enhancement pills", "anatrim",
        "hoodia", "human growth hormone", "hgh supplement", "phentermine",
        "xanax", "valium", "vicodin", "oxycontin", "no prescription needed",
        "without prescription", "think about your health", "health & personal life",
        "health and personal life", "your health and personal",
    )),
    (CAT_COUNTERFEIT, (
        "replica watch", "replica watches", "replica rolex", "rolex replica",
        "omega replica", "replica pens", "replica bags", "luxury replica",
        "replica classics", "high quality replica", "counterfeit merchandise",
        "fake designer", "wholesale rolex", "same quality at lower price",
        "cheap luxury gifts", "discount luxury watches", "best replicas",
        "best replica", "replicas of", "replica store", "swiss replica",
        "designer replica", "replica handbag", "replica designer",
    )),
    (CAT_ADULT, (
        "adult movies", "adult video", "adult website", "nude photos", "nudes",
        "sex dating", "dating for sex", "hot singles", "meet local singles",
        "explicit photos", "private photos", "webcam girls", "lonely women",
        "lonely men", "your dream girl", "sensual experience", "vibrator ring",
        "larger male organ", "male organ", "passionate night", "enlarge penis",
        "enlarge your penis", "penis size", "penis enlargement", "maxdik", "vpxl",
        "bigger mushroom", "add inches", "gain inches", "your manhood",
        "harder erections", "rock hard", "much pleasurable", "size does matter",
        "increase your size", "grow your", "bigger size",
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
    (CAT_SURVEY, (
        "rewards program", "free rewards program", "reward points",
        "claim your reward points", "loyalty rewards", "shopper rewards",
        "product test panel", "producttestpanel", "complete this survey",
        "complete our survey", "customer satisfaction survey", "take our survey",
        "consumer survey", "paid survey", "online survey", "survey rewards",
        "you have been selected to participate", "selected to test",
        "test our products", "free product testing", "exclusive rewards",
    )),
    (CAT_SOFTWARE, (
        "oem software", "download oem", "cheap software", "discount software",
        "software at low", "low price software", "all software", "buy software",
        "software prices", "adobe photoshop", "adobe acrobat", "adobe creative suite",
        "adobe creative", "creative suite", "macromedia studio", "macromedia",
        "microsoft office", "microsoft windows", "windows vista", "windows xp",
        "office professional", "professional retail", "retail version", "full version software",
        "software retail price", "download and save",
    )),
    (CAT_NEWS_LURE, (
        "cnn.com daily top", "daily top 10", "the daily top 10", "cnn alerts",
        "cnn alert", "custom alert", "top videos and stories",
        "the most trusted name in news", "cable news network", "one cnn center",
        "video/partners/email", "you have to see this incredible video",
        "see this incredible video", "you have to see this", "breaking news alert",
        "news alert", "trending video", "watch this video", "click here to watch",
        "full story", "top stories", "manage your settings", "manage your alert",
        "unsubscribe from the daily",
    )),
]

# Category priority order (index 0 = highest priority). "First category in this
# order that has any matching phrase wins" — identical to the original rule.
_PRIORITY_CATEGORIES: list[str] = [category for category, _ in _RULES]


class _AhoCorasick:
    """Multi-phrase matcher that scans each message once.

    Individual ``substring in text`` checks or a big regex alternation both cost
    roughly O(text x phrase_count) for the ~55% of messages that match nothing.
    Aho-Corasick scans the text once in O(text) regardless of how many phrases
    exist, so adding more keywords no longer slows down classification. Each
    phrase carries the priority index of its category; the automaton returns the
    lowest (highest-priority) index found, which reproduces the exact behaviour
    of the ordered keyword loop.
    """

    __slots__ = ("goto", "fail", "out")

    def __init__(self) -> None:
        self.goto: list[dict[str, int]] = [{}]
        self.fail: list[int] = [0]
        self.out: list[int | None] = [None]  # best (min) priority ending here

    def add(self, phrase: str, priority: int) -> None:
        node = 0
        for ch in phrase:
            nxt = self.goto[node].get(ch)
            if nxt is None:
                nxt = len(self.goto)
                self.goto.append({})
                self.fail.append(0)
                self.out.append(None)
                self.goto[node][ch] = nxt
            node = nxt
        cur = self.out[node]
        if cur is None or priority < cur:
            self.out[node] = priority

    def build(self) -> None:
        from collections import deque

        queue: deque[int] = deque()
        for nxt in self.goto[0].values():
            self.fail[nxt] = 0
            queue.append(nxt)
        while queue:
            node = queue.popleft()
            for ch, nxt in self.goto[node].items():
                queue.append(nxt)
                f = self.fail[node]
                while f and ch not in self.goto[f]:
                    f = self.fail[f]
                self.fail[nxt] = self.goto[f].get(ch, 0) if nxt != self.goto[f].get(ch, 0) else 0
                # Fold the fail-link's output in so matching never walks the chain.
                linked = self.out[self.fail[nxt]]
                if linked is not None and (self.out[nxt] is None or linked < self.out[nxt]):
                    self.out[nxt] = linked

    def best_priority(self, text: str) -> int | None:
        """Return the lowest priority index present in text, or None."""
        node = 0
        goto = self.goto
        fail = self.fail
        out = self.out
        best: int | None = None
        for ch in text:
            while node and ch not in goto[node]:
                node = fail[node]
            node = goto[node].get(ch, 0)
            found = out[node]
            if found is not None and (best is None or found < best):
                best = found
                if best == 0:
                    return 0  # highest possible priority; cannot improve
        return best


def _build_automaton() -> _AhoCorasick:
    automaton = _AhoCorasick()
    for priority, (_, keywords) in enumerate(_RULES):
        for keyword in set(keywords):
            automaton.add(keyword, priority)
    automaton.build()
    return automaton


_AUTOMATON = _build_automaton()

_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")

# High-precision markers of an embedded-image payload. Base64 image signatures
# effectively never appear in normal typed prose, so they are safe fallbacks for
# detecting image-only "Bayesian poisoning" spam (an image plus random padding
# text) once every keyword rule has already failed.
_IMAGE_SIGNATURES = (
    "/9j/4aaq",          # JPEG base64 header
    "ivborw0kggo",       # PNG base64 header
    "r0lgodlh",          # GIF89a base64 header
    "r0lgoddh",          # GIF87a base64 header
    "content-type: image/",
    "content-type:image/",
)
_LONG_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{300,}={0,2}")
_WS_RE = re.compile(r"\s+")
# An attached image referenced by filename (name="x.gif" / filename="x.jpg").
_IMAGE_ATTACH_RE = re.compile(r"(?:name|filename)\s*=\s*\"?[^\"\r\n]+\.(?:gif|jpe?g|png|bmp)", re.I)


def _looks_like_image_spam(text: str) -> bool:
    """Detect messages whose real payload is an embedded/attached image."""
    head = str(text)[:40000]
    lowered = head.lower()
    if any(sig in lowered for sig in _IMAGE_SIGNATURES):
        return True
    if _IMAGE_ATTACH_RE.search(head):
        return True
    # MIME base64 payloads are wrapped every ~76 chars, so join lines before
    # testing for a long continuous base64 blob.
    if "base64" in lowered or "content-id" in lowered:
        collapsed = _WS_RE.sub("", head)
        if _LONG_BASE64_RE.search(collapsed):
            return True
    return False


def _normalise(text: str) -> str:
    """Normalize HTML and whitespace without changing scam-specific wording."""
    value = str(text)
    # html.unescape and tag stripping are only needed when the markup is present;
    # skipping them on plain text avoids work on every message.
    if "&" in value:
        value = html.unescape(value)
    if "<" in value:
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
    priority = _AUTOMATON.best_priority(snippet)
    if priority is not None:
        return _PRIORITY_CATEGORIES[priority]
    # Structural fallback: image-payload / obfuscated spam that carries no
    # reliable keyword (checked only after all keyword rules fail).
    if _looks_like_image_spam(text):
        return CAT_IMAGE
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
        ("CNN.com Daily Top 10 - top videos and stories from CNN.com.", CAT_NEWS_LURE),
        ("Adobe Creative Suite and Microsoft Office at low retail price.", CAT_SOFTWARE),
        ("Join our free rewards program and complete this survey for points.", CAT_SURVEY),
        ("A product developed to enlarge penis size with permanent results.", CAT_ADULT),
        ("We suggest the best replicas of OMEGA watches at a big rebate.", CAT_COUNTERFEIT),
        ("Random note.\nContent-Type: image/jpeg\n/9j/4AAQSkZJRgABAgAA", CAT_IMAGE),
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
