"""
category_guidance.py
--------------------
Per-category content library for all four output templates.

Each entry in GUIDANCE is keyed by the category constant from
scam_classifier.py and contains:

  pattern        str   One-line plain-English description of the scam pattern.
  how_to_spot    list  Bullet strings: recognisable signs in the email.
  what_to_do     list  Bullet strings: recommended defensive actions.
  who_targeted   str   Sentence describing the typical victim profile.
  student_note   str   Extra context relevant to Hartnell students (or "").
  staff_note     str   Extra context relevant to Hartnell staff/faculty (or "").

Import this module and call get(category) to retrieve a dict for one
category, or call get_all() to get the full mapping.
"""

from __future__ import annotations
from scam_classifier import (
    CAT_BEC, CAT_GIFT_CARD, CAT_INVOICE, CAT_CREDENTIAL, CAT_PRIZE,
    CAT_ADVANCE_FEE, CAT_TECH_SUPPORT, CAT_JOB, CAT_PACKAGE, CAT_VOICEMAIL,
    CAT_ESIGN, CAT_BANKING, CAT_ROMANCE, CAT_CRYPTO, CAT_CREDIT, CAT_HEALTH,
    CAT_COUNTERFEIT, CAT_ADULT, CAT_MALWARE, CAT_NEWS_LURE, CAT_SOFTWARE,
    CAT_SURVEY, CAT_IMAGE, CAT_OTHER, ALL_CATEGORIES,
)

# ---------------------------------------------------------------------------
# Guidance data
# ---------------------------------------------------------------------------
GUIDANCE: dict[str, dict] = {

    CAT_BEC: {
        "pattern": (
            "An attacker impersonates a senior executive (CEO, president, director) "
            "and pressures an employee to wire money, buy gift cards, or share "
            "sensitive information — often under a false sense of urgency and secrecy."
        ),
        "how_to_spot": [
            "Sender's display name looks like your boss, but the actual email address is a free provider (gmail.com, yahoo.com) or a look-alike domain.",
            "Requests unusual financial actions — wire transfers, gift card purchases — and tells you to keep it confidential.",
            "Creates extreme urgency: 'I need this done in the next 30 minutes.'",
            "Asks you to bypass normal approval processes or not involve your colleagues.",
            "Email arrives outside business hours or while the executive is supposedly traveling.",
        ],
        "what_to_do": [
            "Never act on financial requests that arrive only by email without a secondary confirmation.",
            "Call the executive directly on a known phone number — not one provided in the email.",
            "Forward the email to IT/security (cybersafe@hartnell.edu) before doing anything.",
            "Trust your instincts: if it feels off, verify before acting.",
        ],
        "who_targeted": (
            "Administrative staff, department coordinators, and finance personnel who "
            "regularly handle payments, payroll, or purchasing on behalf of leadership."
        ),
        "student_note": (
            "Students are less common targets for wire-fraud BEC, but impersonation of "
            "a financial aid officer or department chair asking for personal information "
            "follows the same pattern. Always verify requests through official college portals."
        ),
        "staff_note": (
            "Staff in accounts payable, HR, and administrative support are the primary "
            "targets. Establish a callback verification policy for any financial request "
            "that arrives by email alone, regardless of how senior the sender appears."
        ),
    },

    CAT_GIFT_CARD: {
        "pattern": (
            "A scammer — often posing as a boss, colleague, or official — asks the "
            "target to urgently buy retail gift cards (iTunes, Google Play, Amazon, etc.) "
            "and send the card codes by email or text."
        ),
        "how_to_spot": [
            "Request to buy gift cards for any 'official' reason — legitimate organisations never pay via gift card.",
            "Unusual urgency: 'Buy them now, I'll explain later.'",
            "Asks you to scratch off the back and photograph or type the codes.",
            "Sender claims to be too busy, in a meeting, or traveling and can't handle it themselves.",
            "Message is brief and vague, often from a mobile-looking writing style.",
        ],
        "what_to_do": [
            "Stop immediately — no legitimate employer, college, or government agency pays via gift card.",
            "Do not purchase the cards, even if you feel pressured.",
            "Call the person supposedly asking using a known, verified number to confirm.",
            "Report the email to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Anyone with purchasing access or who might feel obligated to help a supervisor "
            "quickly — administrative assistants, department secretaries, and students working "
            "in campus offices are frequent targets."
        ),
        "student_note": (
            "Scammers often pose as a professor or financial aid coordinator asking for 'emergency' "
            "gift cards. Your professor will never ask you to buy gift cards. Forward anything like "
            "this to IT immediately."
        ),
        "staff_note": (
            "Impersonation of the college president or VP is the most common variant hitting "
            "community college staff. Brief the whole department: no gift card request from leadership "
            "is ever legitimate, full stop."
        ),
    },

    CAT_INVOICE: {
        "pattern": (
            "Fraudulent invoices, fake vendor payment requests, or social engineering to change "
            "banking details on file — designed to redirect legitimate payments to attacker-controlled accounts."
        ),
        "how_to_spot": [
            "An invoice arrives from an unfamiliar vendor or slightly misspelled domain.",
            "A known vendor emails to say their bank account details have changed — especially if unsolicited.",
            "Pressure to pay quickly to avoid a penalty or service interruption.",
            "Invoice amounts are unusually large or for vague line items.",
            "Email asks you to update vendor records in your finance system.",
        ],
        "what_to_do": [
            "Always verify a banking-detail change request by calling the vendor on a number you already have on file — not the one in the email.",
            "Route all invoice approval through your standard purchase-order workflow.",
            "Flag any invoice from an unrecognised domain to your supervisor and IT.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Finance staff, accounts payable teams, department heads with budget authority, "
            "and anyone with access to vendor management or payment systems."
        ),
        "student_note": (
            "Students may receive fake 'tuition payment confirmation' or 'fee invoice' emails. "
            "Always pay through the official Hartnell student portal — never by clicking a link in email."
        ),
        "staff_note": (
            "Community colleges are frequent targets of vendor-impersonation fraud around "
            "contract renewal periods. Implement a dual-approval rule for any payment over a set "
            "threshold, and require a voice confirmation for any banking-detail change."
        ),
    },

    CAT_CREDENTIAL: {
        "pattern": (
            "A fake login page or email designed to steal your username and password by "
            "mimicking a trusted service — Microsoft, Google, college portals, or webmail."
        ),
        "how_to_spot": [
            "Email claims your password has expired, your account will be suspended, or unusual sign-in was detected.",
            "Link destination doesn't match the legitimate service URL — hover before clicking.",
            "Poor grammar, generic greeting ('Dear User'), or mismatched logos.",
            "Urgency: 'Act within 24 hours or lose access.'",
            "Asks you to enter your credentials on a page that arrived via email.",
        ],
        "what_to_do": [
            "Never click email links to reset or verify credentials — go directly to the website by typing the address yourself.",
            "Enable multi-factor authentication (MFA) on all college and personal accounts.",
            "If you clicked and entered your password, change it immediately and contact IT.",
            "Report the phishing email to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Everyone with a college or personal account — students, staff, and faculty are all "
            "equally targeted. Credential phishing is the single most common phishing type globally."
        ),
        "student_note": (
            "Watch for fake Hartnell portal or Canvas login pages, especially around financial "
            "aid disbursement or registration periods. The college will never email you a link "
            "demanding an immediate password reset."
        ),
        "staff_note": (
            "Compromised staff credentials can give attackers access to payroll, student records, "
            "and internal systems. MFA on O365/Google Workspace is the single highest-value "
            "defensive step the college can take right now."
        ),
    },

    CAT_PRIZE: {
        "pattern": (
            "Fake prize, lottery, or sweepstakes notifications claiming the target has won money "
            "or a reward they never entered — used to collect personal information or upfront 'fees.'"
        ),
        "how_to_spot": [
            "Claims you won a lottery, sweepstakes, or drawing you don't remember entering.",
            "Asks for personal details (SSN, bank account, address) to 'process' your prize.",
            "Requests an upfront fee, taxes, or processing payment to release winnings.",
            "Uses urgency: 'Claim within 48 hours or prize is forfeited.'",
            "Sender is a free email address, not an official organisation.",
        ],
        "what_to_do": [
            "Delete the email — you cannot win a contest you didn't enter.",
            "Never pay a fee to collect a 'prize.'",
            "Do not provide personal or financial information.",
            "Report to cybersafe@hartnell.edu if received on a college account.",
        ],
        "who_targeted": (
            "Anyone, but students and community members with limited income may be particularly "
            "susceptible to promises of unexpected windfalls."
        ),
        "student_note": (
            "Scammers sometimes pose as scholarship or financial aid award notifications. "
            "Legitimate scholarships never ask you to pay a fee to receive funds. Verify any "
            "award directly with the Financial Aid office."
        ),
        "staff_note": (
            "If a staff member receives a prize notification on a college email address, it "
            "likely indicates the address was harvested from a public directory. Report it so "
            "IT can assess whether other accounts may have been targeted in the same campaign."
        ),
    },

    CAT_ADVANCE_FEE: {
        "pattern": (
            "A promise of a large financial reward (inheritance, business deal, trapped funds) "
            "in exchange for small upfront payments — fees keep escalating until the victim "
            "gives up or runs out of money."
        ),
        "how_to_spot": [
            "Story involves a large sum of money trapped overseas, an inheritance from a distant relative, or a business deal requiring a confidential partner.",
            "Asks for your bank details, a small 'processing fee,' or personal identification 'to unlock the funds.'",
            "Uses official-sounding titles: barrister, diplomat, UN official.",
            "Requests secrecy and warns against involving authorities.",
            "Grammar is often poor; tone is overly formal or religious.",
        ],
        "what_to_do": [
            "Delete immediately — there is no money, only escalating fees.",
            "Never share personal identification or banking information.",
            "Do not respond, even to say 'no' — a response confirms your email is active.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Anyone; older adults and those experiencing financial hardship are "
            "disproportionately targeted by advance-fee fraud."
        ),
        "student_note": (
            "Variations targeting students include fake 'emergency grant' emails or offers "
            "of large scholarship payments that require a small processing fee. Real grants "
            "never require payment to receive."
        ),
        "staff_note": (
            "Advance-fee scams sent to institutional email addresses are often automated mass "
            "campaigns. No specific action beyond deletion and reporting is usually needed, "
            "but volume spikes should be flagged to IT as a harvesting indicator."
        ),
    },

    CAT_TECH_SUPPORT: {
        "pattern": (
            "Fake alerts claiming your computer is infected or a software subscription has "
            "lapsed — pressures you to call a number or grant remote access to a fake 'technician.'"
        ),
        "how_to_spot": [
            "Pop-up or email claiming your device is infected, locked, or has been flagged by Microsoft/Apple.",
            "Provides a phone number to call for 'immediate assistance.'",
            "References a subscription renewal (Norton, McAfee, Geek Squad) you may or may not have.",
            "Asks you to install remote-access software (TeamViewer, AnyDesk).",
            "Creates panic: 'Your data will be deleted in 24 hours.'",
        ],
        "what_to_do": [
            "Do not call the number in the email or pop-up.",
            "Do not install any software at their direction.",
            "Close the browser tab or window — do not click anything on a pop-up.",
            "If you already gave remote access, disconnect immediately, change all passwords, and call IT.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Users less familiar with IT systems — often older adults or those who rely heavily "
            "on their device for work. Students using personal laptops for coursework are also targeted."
        ),
        "student_note": (
            "If you receive a scary 'your computer is infected' pop-up while on a college network, "
            "close the browser and contact the IT Help Desk directly. Do not call any number shown "
            "in the alert."
        ),
        "staff_note": (
            "Fake 'subscription renewal' invoices for antivirus or IT services are a variant "
            "that targets staff email. Route any unexpected renewal notice through your normal "
            "IT procurement process before paying or calling."
        ),
    },

    CAT_JOB: {
        "pattern": (
            "Fake job offers — often for remote, flexible, or 'no experience needed' roles — "
            "used to harvest personal information, extract upfront payments, or launder money "
            "via the victim's bank account."
        ),
        "how_to_spot": [
            "Unsolicited job offer with vague job description and unusually high pay for simple tasks.",
            "No formal interview — you're 'hired' immediately after a brief email exchange.",
            "Requests your Social Security Number, bank details, or a copy of your ID early in the process.",
            "Asks you to receive and forward payments or packages ('reshipping mule' variant).",
            "Company name is slightly misspelled or doesn't appear in a web search.",
        ],
        "what_to_do": [
            "Research the company independently — search their name + 'scam' or 'reviews.'",
            "Never provide banking details, SSN, or ID copies to an employer you have not verified in person or through a trusted channel.",
            "Do not accept a job that involves forwarding payments or packages.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Students actively seeking part-time or remote work are the most common targets "
            "at community colleges. Scammers frequently target college job boards and student email lists."
        ),
        "student_note": (
            "If a job offer arrives via your Hartnell email or appears on a campus job board "
            "and seems too good to be true, verify it with the Career Center before responding. "
            "Legitimate employers will not ask for bank account numbers during the application process."
        ),
        "staff_note": (
            "Fraudulent job postings sometimes impersonate the college itself, advertising "
            "positions and collecting student resumes. Alert the HR department and Career Center "
            "if you spot impersonation of Hartnell in a job listing."
        ),
    },

    CAT_PACKAGE: {
        "pattern": (
            "Fake delivery notifications from UPS, FedEx, USPS, or DHL claiming a package "
            "is held, missed, or requires a small fee — used to steal payment card details "
            "or credentials."
        ),
        "how_to_spot": [
            "Email or text about a package you don't remember ordering or a delivery you weren't expecting.",
            "Link to 'track' or 'reschedule' leads to a fake carrier website asking for card payment.",
            "Requests a small customs or redelivery fee — real carriers almost never email fee requests.",
            "Tracking number in the email doesn't match anything on the real carrier's website.",
            "Sender address doesn't match the carrier's official domain.",
        ],
        "what_to_do": [
            "Go to the carrier's official website directly (ups.com, fedex.com, usps.com) and enter your tracking number there — never click the link in the email.",
            "Do not enter payment details on a site reached via an email link.",
            "If you are expecting a package, confirm with the sender directly.",
            "Report suspicious delivery emails to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Anyone who shops online — students, staff, and faculty. Volume spikes around "
            "major shopping periods (back-to-school, holidays)."
        ),
        "student_note": (
            "Be extra cautious at the start of semester when textbooks and supplies are arriving. "
            "If you get a 'missed delivery' email, look up the tracking number directly on the "
            "carrier's website before clicking anything."
        ),
        "staff_note": (
            "Fake delivery emails targeting college addresses often try to mimic internal "
            "mail-room notifications. Confirm large or unexpected package notifications with "
            "the mail room by phone before paying any fees."
        ),
    },

    CAT_VOICEMAIL: {
        "pattern": (
            "A notification claiming you have a new voicemail or audio message, with a link "
            "to 'listen' — the link leads to a credential-harvesting page or malware download."
        ),
        "how_to_spot": [
            "Email says you have a missed call or new voicemail, often with an attached audio file or link.",
            "Sender is unfamiliar or the email address doesn't match any voicemail service you use.",
            "Attached file has an unusual extension (.html, .exe) rather than a standard audio format.",
            "Link destination looks like a login page for Microsoft, Google, or your email provider.",
        ],
        "what_to_do": [
            "Don't click the link or open the attachment.",
            "Check your actual voicemail through your phone or official office phone system.",
            "If you clicked and entered credentials, change your password and contact IT.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Staff and faculty with office phone systems that send voicemail-to-email notifications "
            "are the typical targets — attackers mimic the legitimate service."
        ),
        "student_note": (
            "If you receive a voicemail notification from a number you don't recognise on your "
            "college email, do not click it. Access your voicemail directly from your phone."
        ),
        "staff_note": (
            "The college's legitimate voicemail-to-email service will always come from a known, "
            "fixed sender address. If the domain or format looks different from what you usually "
            "receive, treat it as phishing and report it."
        ),
    },

    CAT_ESIGN: {
        "pattern": (
            "Fake e-signature requests impersonating DocuSign, Adobe Sign, or similar services — "
            "the 'document' link leads to a credential phishing page or a malware download."
        ),
        "how_to_spot": [
            "An unexpected request to sign a document from someone you don't recognise or weren't expecting.",
            "Sender's email domain doesn't match the e-signature service's real domain (docusign.com, adobe.com).",
            "Clicking the link takes you to a login page rather than directly to the document.",
            "Document is vague — 'important agreement,' 'contract update' — with no specific details.",
            "Urgency: 'Sign before end of business today.'",
        ],
        "what_to_do": [
            "Verify the request with the supposed sender through a separate email or phone call.",
            "Go to the e-signature provider's website directly and log in there to check for pending documents.",
            "Do not enter your college credentials on any site reached via an unexpected e-signature email.",
            "Report to cybersafe@hartnell.edu.",
        ],
        "who_targeted": (
            "Staff and faculty who regularly sign or approve documents electronically — "
            "HR, legal, purchasing, and department administrators."
        ),
        "student_note": (
            "Enrollment agreements and financial aid forms may legitimately arrive via e-signature "
            "services. If in doubt about whether a request is real, call the issuing office directly "
            "before signing."
        ),
        "staff_note": (
            "Establish a known list of the e-signature senders your department uses and flag "
            "anything outside that list for verification. A quick confirmation call before signing "
            "takes 30 seconds and prevents a potential data breach."
        ),
    },

    CAT_BANKING: {
        "pattern": (
            "Impersonation of a bank or credit union — fake fraud alerts, account-suspension "
            "notices, or login verification requests designed to steal credentials or payment data."
        ),
        "how_to_spot": [
            "Email about suspicious activity on an account, often with urgent language.",
            "Sender domain is slightly off: 'bankofamerica-alerts.com' instead of 'bankofamerica.com.'",
            "Link to 'verify your account' or 'confirm your identity' leads to a fake login page.",
            "Requests full debit card number, PIN, or online banking password.",
            "Uses generic greeting: 'Dear Valued Customer' rather than your name.",
        ],
        "what_to_do": [
            "Never click a link in a banking email — log in directly at the bank's official website or call the number on the back of your card.",
            "Your bank will never ask for your PIN or full password by email.",
            "If you're worried about your account, call your bank directly.",
            "Report the email to cybersafe@hartnell.edu if it arrived on a college account.",
        ],
        "who_targeted": (
            "Anyone with a bank account. Students who receive BankMobile or financial aid "
            "disbursements are particularly targeted by bank-impersonation emails timed "
            "around disbursement periods."
        ),
        "student_note": (
            "Watch for fake BankMobile or disbursement alerts around financial aid payment dates. "
            "Access your disbursement information only through the official Hartnell student portal "
            "or the BankMobile app — never through an email link."
        ),
        "staff_note": (
            "Fake banking emails occasionally target college departmental accounts or bursar "
            "systems. Any banking alert arriving in a college inbox should be verified with "
            "the Finance office before any action is taken."
        ),
    },

    CAT_ROMANCE: {
        "pattern": (
            "A fake romantic relationship — often initiated on social media or dating apps "
            "and eventually migrating to email — where the scammer builds trust over weeks or "
            "months before manufacturing a crisis requiring money."
        ),
        "how_to_spot": [
            "Contact from an unknown person expressing rapid, intense romantic interest.",
            "Person claims to be overseas — military deployed abroad, an engineer on an oil rig, a doctor with Doctors Without Borders.",
            "Profile photos look like stock images or belong to a real person the scammer is impersonating.",
            "Eventually requests money for an emergency: medical, travel, legal trouble.",
            "Asks you to move communication to WhatsApp, Google Hangouts, or a less monitored platform.",
        ],
        "what_to_do": [
            "Reverse-image-search profile photos to check if they're stolen.",
            "Never send money to someone you have not met in person, regardless of the story.",
            "Talk to a trusted friend or family member if you're developing an online relationship.",
            "Report to cybersafe@hartnell.edu and, for financial losses, to the FTC at reportfraud.ftc.gov.",
        ],
        "who_targeted": (
            "Adults of all ages, particularly those who are single, recently widowed or divorced, "
            "or who have expressed loneliness online. Scammers are not age-discriminating."
        ),
        "student_note": (
            "Online romantic scams increasingly target college students through social media. "
            "Be cautious of anyone who quickly becomes intensely interested in you online "
            "but always has a reason they can't meet in person."
        ),
        "staff_note": (
            "Romance scam emails arriving at a college address are uncommon but do occur — "
            "typically mass-blast campaigns. Report and delete. Provide resources to any "
            "colleague who may have responded to such an email personally."
        ),
    },

    CAT_CRYPTO: {
        "pattern": (
            "Fake cryptocurrency investment platforms, wallet recovery scams, or 'pig butchering' "
            "schemes — promises of extraordinary returns used to steal money or private wallet keys."
        ),
        "how_to_spot": [
            "Promises of guaranteed high returns on crypto investments.",
            "Urgency to invest quickly before a 'limited window' closes.",
            "Request to connect your crypto wallet to an unfamiliar site.",
            "Claims you can recover lost crypto for a fee.",
            "Celebrity endorsements that look real but are AI-generated or deepfaked.",
            "Site looks professional but has no verifiable regulatory registration.",
        ],
        "what_to_do": [
            "Research any investment platform with a sceptical eye — search name + 'scam' or check FINRA BrokerCheck.",
            "Never share your wallet's private key or seed phrase with anyone, for any reason.",
            "If promised returns sound too good to be true, they are.",
            "Report investment fraud to the SEC at sec.gov/tcr.",
            "Report to cybersafe@hartnell.edu if received on a college account.",
        ],
        "who_targeted": (
            "Young adults interested in technology and finance are disproportionately targeted, "
            "making students a primary demographic. Older adults are targeted by 'recovery' variants."
        ),
        "student_note": (
            "Social media and Discord servers promoting 'exclusive' crypto trading groups are "
            "a common entry point for these scams. If someone in an online community starts "
            "pushing you toward a specific trading platform, be very sceptical."
        ),
        "staff_note": (
            "Crypto investment spam arriving in college inboxes is usually a mass campaign. "
            "Report and delete. Consider forwarding an awareness note to your department if "
            "the volume is high, as it may indicate a harvested distribution list."
        ),
    },

    CAT_CREDIT: {
        "pattern": (
            "Messages promise credit repair, debt cancellation, mortgage relief, or student-loan "
            "forgiveness, then collect fees, credentials, or sensitive financial information."
        ),
        "how_to_spot": [
            "Promises to remove accurate negative credit information or guarantee a score increase.",
            "Claims debt or student loans can be erased immediately for an upfront fee.",
            "Requests Social Security, loan, banking, or portal credentials through an unsolicited link.",
            "Uses urgency around a supposedly expiring government relief program.",
        ],
        "what_to_do": [
            "Verify student-loan information through StudentAid.gov and known loan-servicer channels.",
            "Do not pay upfront for guaranteed credit repair or debt forgiveness.",
            "Do not provide Social Security or financial account information from an email link.",
            "Report the message to cybersafe@hartnell.edu.",
        ],
        "who_targeted": "Students, borrowers, mortgage holders, and community members experiencing financial pressure.",
        "student_note": "Financial-aid and student-loan deadlines create ideal cover for fake relief programs. Start with the official Financial Aid office or StudentAid.gov.",
        "staff_note": "Route benefits, payroll, or debt-relief offers through established HR and financial-wellness resources before sharing them internally.",
    },

    CAT_HEALTH: {
        "pattern": (
            "Unsolicited pharmacy, medication, enhancement, or weight-loss advertising directs "
            "recipients to unlicensed storefronts that may steal payment data or sell unsafe products."
        ),
        "how_to_spot": [
            "Unsolicited offers for prescription medicine without a valid prescription.",
            "Prices far below normal pharmacy pricing or claims of guaranteed medical results.",
            "Obscured product names, unusual spelling, and frequently changing web domains.",
            "No verifiable pharmacy license, physical address, or clinician involvement.",
        ],
        "what_to_do": [
            "Do not buy medicine or supplements from links in unsolicited messages.",
            "Use a licensed pharmacy and consult a qualified healthcare professional.",
            "Do not enter payment or medical information on an unverified storefront.",
            "Report and delete the message.",
        ],
        "who_targeted": "Broad consumer audiences, especially people seeking lower medication costs or sensitive health products.",
        "student_note": "Use established healthcare and pharmacy services rather than discount links sent to your college inbox.",
        "staff_note": "High-volume pharmacy spam usually indicates bulk address harvesting; report volume spikes so IT can tune filtering.",
    },

    CAT_COUNTERFEIT: {
        "pattern": (
            "Retail spam advertises replica luxury goods or implausibly discounted electronics, "
            "often leading to counterfeit products, card theft, or websites that never deliver."
        ),
        "how_to_spot": [
            "Uses terms such as replica, wholesale luxury, or same quality for a fraction of the price.",
            "Advertises major brands at prices that are not commercially realistic.",
            "Uses an unrelated, recently created, or misspelled storefront domain.",
            "Provides no trustworthy returns policy, business address, or buyer protection.",
        ],
        "what_to_do": [
            "Do not purchase through unsolicited retail links.",
            "Navigate to known retailers directly and verify the seller independently.",
            "If card details were submitted, contact the card issuer and monitor transactions.",
            "Report and delete the message.",
        ],
        "who_targeted": "Consumers attracted to luxury brands, electronics, and steep limited-time discounts.",
        "student_note": "Back-to-school electronics and brand-name discounts are common hooks; if the price is implausible, avoid the link.",
        "staff_note": "Treat unsolicited procurement discounts as unverified vendors and use approved purchasing channels.",
    },

    CAT_ADULT: {
        "pattern": (
            "Unsolicited dating or adult-content messages use provocative material to drive clicks, "
            "collect payment data, install malware, or begin longer social-engineering scams."
        ),
        "how_to_spot": [
            "Unexpected explicit, dating, or webcam invitations from unknown senders.",
            "Links use unrelated domains or promise private photos and immediate contact.",
            "Requests payment, identity details, or movement to a private messaging service.",
            "Attachments or downloads claim to contain photos or videos.",
        ],
        "what_to_do": [
            "Do not click links, open attachments, reply, or send payment.",
            "Report the message through the normal security channel and delete it.",
            "If credentials or payment data were entered, change credentials and contact the provider.",
            "Contact IT if an attachment was opened or software downloaded.",
        ],
        "who_targeted": "Broad recipient lists; messages may be tailored using publicly available personal information.",
        "student_note": "Do not move unsolicited contacts to personal messaging apps or share private material with unknown people.",
        "staff_note": "Handle reports discreetly and focus on the malicious link, attachment, or payment behavior rather than the content theme.",
    },

    CAT_MALWARE: {
        "pattern": (
            "A message pressures the recipient to download an attachment, installer, document, "
            "invoice, media file, or pirated application that may execute malicious code."
        ),
        "how_to_spot": [
            "Unexpected attachment or download link with little context.",
            "Instructions to enable macros, enable content, bypass warnings, or install a viewer.",
            "Executable, script, archive, or HTML attachment disguised as a document.",
            "Software, movies, or paid products offered as unusually cheap or free downloads.",
        ],
        "what_to_do": [
            "Do not download or open the file and do not enable macros or active content.",
            "Verify an expected document with the sender through a separate known channel.",
            "If opened, disconnect the device from the network and contact IT immediately.",
            "Forward the original message to cybersafe@hartnell.edu for analysis.",
        ],
        "who_targeted": "Anyone who routinely receives documents, invoices, shared files, media, or software links.",
        "student_note": "Avoid pirated course software and unexpected shared-file downloads; use college-provided software sources.",
        "staff_note": "Invoices and shared documents are common malware covers. Verify unexpected attachments before opening them.",
    },

    CAT_NEWS_LURE: {
        "pattern": (
            "Spam disguised as breaking-news or video alerts — often mimicking outlets like "
            "CNN — using sensational 'you have to see this' links that lead to scam sites or malware."
        ),
        "how_to_spot": [
            "An unsolicited 'news alert,' 'daily top 10,' or 'watch this video' email you never subscribed to.",
            "Links point to unfamiliar domains rather than the real news outlet.",
            "Sensational headlines whose only purpose is to make you click.",
            "Sender address doesn't match the news organisation it claims to be.",
        ],
        "what_to_do": [
            "Don't click the links; if curious, go to the news outlet's site directly.",
            "Never enter login details on a page reached from a news-alert email.",
            "Report to cybersafe@hartnell.edu and delete.",
        ],
        "who_targeted": "Broad recipient lists; anyone who follows online news is a potential click.",
        "student_note": "If a 'breaking news' email lands in your Hartnell inbox, treat the links as unsafe and visit the outlet directly.",
        "staff_note": "High-volume news-lure spam usually signals a harvested distribution list; report spikes to IT.",
    },

    CAT_SOFTWARE: {
        "pattern": (
            "Advertising for cheap 'OEM' or heavily discounted brand-name software (Adobe, "
            "Microsoft) that leads to pirated, non-functional, or malware-laden downloads and card theft."
        ),
        "how_to_spot": [
            "Big-name software offered at a tiny fraction of the real price.",
            "Buzzwords like 'OEM,' 'retail price,' 'download and save.'",
            "Unfamiliar storefront domain with no verifiable company details.",
            "Pressure to buy or download immediately.",
        ],
        "what_to_do": [
            "Don't buy or download; use official vendor or campus-licensed software.",
            "Don't enter payment details on the storefront.",
            "Report to cybersafe@hartnell.edu and delete.",
        ],
        "who_targeted": "Cost-conscious buyers and students seeking expensive design or office software.",
        "student_note": "Use Hartnell-provided or official student-licensed software rather than discount links sent to your inbox.",
        "staff_note": "Route software purchasing through approved IT procurement; treat unsolicited software deals as unverified.",
    },

    CAT_SURVEY: {
        "pattern": (
            "Fake surveys, 'rewards programs,' or product-testing offers that promise gift cards "
            "or prizes in order to harvest personal data or payment details."
        ),
        "how_to_spot": [
            "Unsolicited 'complete this survey for a reward' or 'you've been selected as a product tester.'",
            "Asks for personal details, a shipping fee, or card information to claim the reward.",
            "Generic sender and a link to an unfamiliar site.",
            "Reward is disproportionately large for a short survey.",
        ],
        "what_to_do": [
            "Don't complete the survey or pay any 'shipping' or 'processing' fee.",
            "Don't provide personal or payment information.",
            "Report to cybersafe@hartnell.edu and delete.",
        ],
        "who_targeted": "Broad consumer lists; students and staff drawn in by gift-card or reward offers.",
        "student_note": "No legitimate survey requires a fee or your card number to send you a reward.",
        "staff_note": "Treat reward/survey offers to college addresses as harvesting attempts and report volume spikes.",
    },

    CAT_IMAGE: {
        "pattern": (
            "Spam that hides its real message inside an image, or pads the text with random "
            "passages, to slip past word-based filters. Detected structurally rather than by keywords."
        ),
        "how_to_spot": [
            "The email is mostly one large image with little or no readable text.",
            "The body contains blocks of random, unrelated sentences or gibberish.",
            "The message renders as a picture you're expected to click.",
            "Little context and an unfamiliar sender.",
        ],
        "what_to_do": [
            "Don't click the image or any embedded link.",
            "Don't download attached images from unknown senders.",
            "Report to cybersafe@hartnell.edu and delete.",
        ],
        "who_targeted": "Broad recipient lists; this is an evasion technique used across many spam campaigns.",
        "student_note": "If an email is basically just a picture with a link, don't click it — report it.",
        "staff_note": "Image-only spam signals filter-evasion campaigns; forward samples to IT to help tune detection.",
    },

    CAT_OTHER: {
        "pattern": (
            "A phishing or spam email that doesn't fit neatly into a specific category — "
            "could be a new emerging scam type, a hybrid, or a low-signal message."
        ),
        "how_to_spot": [
            "Something about the email feels wrong, even if you can't pin down exactly why.",
            "Requests personal information, credentials, or money through an unusual channel.",
            "Sender is unknown and the message is unsolicited.",
            "Contains links or attachments you weren't expecting.",
        ],
        "what_to_do": [
            "When in doubt, don't click, don't reply, don't open attachments.",
            "Forward to cybersafe@hartnell.edu so IT can investigate and categorise it.",
            "Delete from your inbox after reporting.",
            "If you accidentally clicked something, contact IT immediately.",
        ],
        "who_targeted": (
            "Anyone. Uncategorised phishing can target any member of the community."
        ),
        "student_note": (
            "If something in your Hartnell inbox looks suspicious but you're not sure what "
            "kind of scam it is, report it anyway. IT would rather investigate a false alarm "
            "than have a real threat go unreported."
        ),
        "staff_note": (
            "Uncategorised phishing in staff inboxes often represents new or evolving campaign "
            "types. Reporting these is especially valuable — it helps IT identify emerging "
            "threats before they become widespread."
        ),
    },
}


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------

def get(category: str) -> dict:
    """
    Return the guidance dict for a single category.
    Falls back to CAT_OTHER guidance if category is unrecognised.
    """
    return GUIDANCE.get(category, GUIDANCE[CAT_OTHER])


def get_all() -> dict[str, dict]:
    """Return the full category -> guidance mapping."""
    return GUIDANCE


def categories_in_priority_order() -> list[str]:
    """
    Return all category constants in classifier priority order
    (matching ALL_CATEGORIES from scam_classifier.py).
    """
    return list(ALL_CATEGORIES)


# ---------------------------------------------------------------------------
# Quick self-test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    for cat in ALL_CATEGORIES:
        g = get(cat)
        assert "pattern" in g, f"Missing 'pattern' for {cat}"
        assert "how_to_spot" in g and len(g["how_to_spot"]) > 0, f"Missing how_to_spot for {cat}"
        assert "what_to_do" in g and len(g["what_to_do"]) > 0, f"Missing what_to_do for {cat}"
        assert "who_targeted" in g, f"Missing who_targeted for {cat}"
        assert "student_note" in g, f"Missing student_note for {cat}"
        assert "staff_note" in g, f"Missing staff_note for {cat}"
        print(f"  ✓ {cat}")
    print(f"\nAll {len(ALL_CATEGORIES)} categories have complete guidance.")
