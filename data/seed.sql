-- ScamLens Seed Data (Part 2): 20 Detection Rules
-- Categories covered:
--   urgency, payment_request, credential_request, threats,
--   too_good_to_be_true, impersonation, generic_greeting
--
-- Patterns are raw PCRE bodies (compiled by Analyzer.php with '#' delimiters and 'iu' flags).

DELETE FROM rules;

INSERT INTO rules (name, category, pattern, weight, explanation) VALUES
-- 1-3: Urgency
(
    'Immediate Action Deadline',
    'urgency',
    '\b(?:act\s+now|urgent(?:ly)?|immediate(?:ly)?|within\s+\d+\s+hours?|expires?\s+(?:today|soon|in\s+\d+)|last\s+chance|final\s+(?:notice|warning|reminder))\b',
    20,
    'Creates artificial time pressure so you act before stopping to verify.'
),
(
    'Account Locked or Suspended Claim',
    'urgency',
    '\b(?:account|card|profile|access|service)\b.{0,35}\b(?:suspend(?:ed)?|lock(?:ed)?|frozen|disabl(?:ed)?|restrict(?:ed)?|compromis(?:ed)?|deactivat(?:ed)?)\b',
    20,
    'Claims your account is locked or suspended to trigger panic and quick clicks.'
),
(
    'Secrecy Instruction',
    'urgency',
    '\b(?:do\s+not\s+tell\s+anyone|keep\s+this\s+(?:confidential|secret|between\s+us)|don''?t\s+call\s+(?:your|the)\s+bank|stay\s+on\s+the\s+line)\b',
    25,
    'Pressures you to stay silent so friends, family, or your bank cannot warn you.'
),

-- 4-7: Payment Request (gift cards, crypto, wire/P2P, small fee)
(
    'Gift Card Payment Request',
    'payment_request',
    '\b(?:gift\s*cards?|apple\s*card|google\s*play\s*card|steam\s*card|target\s*card|razer\s*gold|scratch\s+off\s+the\s+(?:pin|code))\b',
    45,
    'Asks for payment via gift cards. Legitimate companies and government agencies never accept gift cards.'
),
(
    'Cryptocurrency Payment Request',
    'payment_request',
    '\b(?:bitcoin|btc|ethereum|eth|usdt|tether|crypto(?:currency)?\s*(?:wallet|address|atm|deposit|transfer|group)|bitcoin\s*atm)\b',
    35,
    'Requests or promotes cryptocurrency transfers, which are irreversible and commonly used in scams.'
),
(
    'Wire or P2P Transfer Request',
    'payment_request',
    '\b(?:wire\s+transfer|western\s+union|moneygram|zelle|cash\s*app|venmo)\b.{0,40}\b(?:send|pay|transfer|fee|deposit|refund)\b|\b(?:send|pay|transfer)\b.{0,30}\b(?:wire\s+transfer|western\s+union|moneygram|zelle|cash\s*app|venmo)\b',
    30,
    'Asks you to send money via wire transfer or peer-to-peer apps, which offer little fraud protection against strangers.'
),
(
    'Small Release or Toll Fee',
    'payment_request',
    '\b(?:redelivery|customs|clearance|processing|handling|release|unpaid\s+toll)\s+fee\b|\$\s*[0-9]+(?:\.[0-9]{2})?\s+(?:fee|toll)\b',
    30,
    'Requests a small fee for a delivery, toll, or refund—often used to steal your credit card details.'
),

-- 8-10: Credential Request (password, SSN, OTP)
(
    'Password or PIN Request',
    'credential_request',
    '\b(?:verify|confirm|update|reset|re-?enter|provide|send)\b.{0,30}\b(?:password|passcode|pin|login\s+details|credentials)\b',
    35,
    'Asks you to enter or share your password or PIN, which legitimate organizations never request by text or email.'
),
(
    'SSN or Sensitive Banking Info Request',
    'credential_request',
    '\b(?:social\s+security(?:\s+number)?|ssn|tax\s+id|ein|routing\s+number|bank\s+account\s+number|cvv|card\s+number)\b',
    45,
    'Requests highly sensitive identity or banking numbers such as your SSN, bank account, or card CVV.'
),
(
    'One-Time Passcode (OTP) Request',
    'credential_request',
    '(?<!never\s)(?<!do\snot\s)(?<!don''t\s)\b(?:send|reply(?:\s+with)?|share|read\s+back|give|provide|confirm|enter)\b.{0,30}\b(?:otp|one[- ]time\s+(?:code|passcode|password)|verification\s+code|security\s+code|6[- ]digit\s+(?:code|verification\s+code))\b',
    35,
    'Asks you to hand over a one-time verification code, which allows someone else to hijack your account.'
),

-- 11-13: Threats
(
    'Arrest or Police Warrant Threat',
    'threats',
    '\b(?:arrest\s+warrant|warrant\s+for\s+your\s+arrest|police\s+will\s+arrive|federal\s+agents|sheriff''?s\s+office|criminal\s+charges)\b',
    40,
    'Threatens arrest or police action to scare you into paying or sharing personal information.'
),
(
    'Lawsuit or License Suspension Threat',
    'threats',
    '\b(?:legal\s+action|lawsuit|court\s+summons|wage\s+garnishment|license\s+suspension|collection\s+agency)\b',
    30,
    'Uses legal or license-suspension threats to rush you into compliance without checking official records.'
),
(
    'Unauthorized Activity Scare',
    'threats',
    '\b(?:unusual\s+(?:activity|login|sign[- ]in)|unauthorized\s+(?:charge|transaction|purchase|access)|fraud\s+alert)\b.{0,50}\b(?:click|tap|reply|call|verify|confirm|cancel)\b',
    25,
    'Claims suspicious activity or an unauthorized charge and pushes you to act through a link or reply.'
),

-- 14-16: Too Good To Be True
(
    'Lottery, Prize, or Unclaimed Grant',
    'too_good_to_be_true',
    '\b(?:you(?:''ve|\s+have)?\s+won|congratulations[!,\s].{0,30}(?:winner|prize|reward|selected)|unclaimed\s+(?:funds|prize|grant)|sweepstakes|lottery)\b',
    35,
    'Promises an unexpected prize, grant, or reward—a classic hook to collect personal info or upfront fees.'
),
(
    'Guaranteed High Investment Returns',
    'too_good_to_be_true',
    '\b(?:guaranteed\s+(?:profit|return|income)|double\s+your\s+money|risk[- ]free\s+investment|\d{2,3}%\s+(?:daily|weekly|monthly)\s+return)\b',
    35,
    'Promises guaranteed or unusually high returns with little or no risk, a hallmark of investment scams.'
),
(
    'Easy High-Pay Remote Job Offer',
    'too_good_to_be_true',
    '\b(?:no\s+experience\s+needed|work\s+from\s+home.{0,25}\$\d{3,4}\s*(?:\/|\s*per\s*)\s*(?:day|week)|easy\s+online\s+tasks|mystery\s+shopper)\b',
    25,
    'Offers unusually high pay for minimal effort or simple online tasks, common in fake-check and task scams.'
),

-- 17-19: Impersonation
(
    'Delivery or Toll Agency Impersonation',
    'impersonation',
    '\b(?:usps|ups|fedex|dhl|e-?zpass|sunpass|fastrak|postal\s+service)\b.{0,50}\b(?:incomplete\s+address|delivery\s+(?:attempt|failed|fee)|unpaid\s+toll|re-?schedule|confirm\s+address|avoid\s+return)\b',
    20,
    'References a US delivery carrier or toll agency alongside an address issue, tracking prompt, or unpaid fee.'
),
(
    'Major Brand or Bank Alert Impersonation',
    'impersonation',
    '\b(?:amazon|paypal|apple|microsoft|geek\s*squad|venmo|bank\s+of\s+america|chase|wells\s+fargo|citibank|netflix)\b.{0,55}\b(?:verify|suspend(?:ed)?|lock(?:ed)?|refund|invoice|auto-?renew|unauthorized|billing\s+issue)\b',
    20,
    'Combines a well-known brand or bank name with an account, billing, or refund alert—commonly spoofed by scammers.'
),
(
    'US Government Agency Impersonation',
    'impersonation',
    '\b(?:irs|internal\s+revenue\s+service|social\s+security\s+administration|ssa|medicare|dmv|fbi|ftc)\b.{0,55}\b(?:suspend(?:ed)?|owed|back\s+taxes|penalty|verify|benefit|warrant|refund)\b',
    25,
    'Claims to be from a US government agency regarding taxes, benefits, or penalties. Agencies normally initiate contact by mail.'
),

-- 20: Generic Greeting
(
    'Generic Mass Greeting',
    'generic_greeting',
    '\b(?:dear\s+(?:customer|user|client|valued\s+member|account\s+holder|beneficiary|sir\/madam)|attention:\s+account\s+holder)\b',
    10,
    'Uses a generic greeting instead of your real name, typical of mass-sent phishing messages.'
);

-- Seed common US-targeted brands and their official root domains for UrlInspector.
DELETE FROM brands;

INSERT INTO brands (name, official_domain) VALUES
('PayPal', 'paypal.com'),
('Amazon', 'amazon.com'),
('USPS', 'usps.com'),
('UPS', 'ups.com'),
('FedEx', 'fedex.com'),
('Chase', 'chase.com'),
('Bank of America', 'bankofamerica.com'),
('Wells Fargo', 'wellsfargo.com'),
('Citibank', 'citibank.com'),
('Apple', 'apple.com'),
('Microsoft', 'microsoft.com'),
('Netflix', 'netflix.com'),
('Venmo', 'venmo.com'),
('Cash App', 'cash.app'),
('Zelle', 'zellepay.com'),
('IRS', 'irs.gov'),
('Social Security', 'ssa.gov'),
('Walmart', 'walmart.com'),
('Coinbase', 'coinbase.com');

-- Seed 20 original US scam guides for /scams and /scams/{slug}.
-- Uses UPSERT on slug so re-seeding updates copy without deleting report counts.
INSERT INTO scam_types (slug, title, summary, how_it_works, common_red_flags, what_to_do, report_url) VALUES
(
    'usps-missed-delivery-text',
    'USPS Missed Delivery Text Scam',
    'Text messages claiming a postal package cannot be delivered due to an incomplete address or unpaid redelivery fee.',
    'Scammers send mass SMS messages pretending to be the U.S. Postal Service. They include a lookalike link leading to a fake tracking page that asks for your home address and a small card payment—usually a few dollars—so they can harvest your credit or debit card details.',
    'Comes from an unfamiliar personal phone number or international email address' || char(10) ||
    'Uses a shortened link or non-usps.com web address (such as .top or .xyz)' || char(10) ||
    'Requests a small redelivery fee or immediate address confirmation within 24 hours',
    'Close the page immediately without entering card details.' || char(10) ||
    'If you submitted payment info, call the number on the back of your card to freeze or replace it.' || char(10) ||
    'Check real tracking numbers only at usps.com and forward the spam text to 7726.',
    'https://ftc.gov/reportfraud'
),
(
    'irs-refund-scam',
    'IRS Tax Refund & Penalty Scam',
    'Emails, texts, or calls claiming you qualify for an unclaimed tax refund or face arrest over unpaid back taxes.',
    'Fraudsters impersonate the Internal Revenue Service to trigger excitement about a surprise refund or panic over an alleged tax bill. The message pushes you to click a fake portal to enter your Social Security number and bank routing details, or demands immediate payment via wire transfer or gift cards.',
    'Threatens immediate arrest, lawsuits, or passport revocation' || char(10) ||
    'Promises an unexpected refund if you verify your SSN or bank details online' || char(10) ||
    'Asks for payment using gift cards, cryptocurrency, or wire transfers',
    'If you clicked a link, leave the page and do not enter tax or banking details.' || char(10) ||
    'If you shared your Social Security number or bank info, contact your bank, place a fraud alert with credit bureaus, and visit IdentityTheft.gov.' || char(10) ||
    'Verify your real tax account only by typing irs.gov directly into your browser.',
    'https://ftc.gov/reportfraud'
),
(
    'fake-job-offer',
    'Fake Remote Job Offer Scam',
    'Unsolicited offers for high-paying remote work, package forwarding, or simple online tasks with little or no interview.',
    'Scammers reach out via text, WhatsApp, or job boards offering generous hourly or daily pay for flexible remote tasks. Once you accept, they either send a fake check and ask you to wire back part of it for "equipment," or demand upfront cryptocurrency deposits to unlock task payouts.',
    'High pay offered with no real interview or experience required' || char(10) ||
    'Asks you to deposit a check and send money back via Zelle, wire, or gift cards' || char(10) ||
    'Moves the conversation quickly to encrypted messaging apps or requests crypto deposits',
    'Stop replying and do not deposit checks or send money for starter equipment.' || char(10) ||
    'If you already deposited a check or sent funds, notify your bank''s fraud team immediately because fake checks can bounce weeks later.' || char(10) ||
    'If you shared your SSN or ID on a fake onboarding form, lock your credit files right away.',
    'https://ftc.gov/reportfraud'
),
(
    'bank-fraud-alert-scam',
    'Fake Bank Fraud Alert Scam',
    'Texts or emails warning of a suspicious charge or locked bank account and urging you to verify your login or passcode.',
    'Attackers spoof your bank''s name and claim a large purchase is pending or your account has been frozen. The link opens a replica login page, or a caller posing as the fraud department tricks you into reading back your one-time verification code so they can drain your account.',
    'Creates panic with claims of an unauthorized transfer or frozen debit card' || char(10) ||
    'Links to a lookalike domain instead of your bank''s official site' || char(10) ||
    'Asks for your password, PIN, or one-time 6-digit security code',
    'If you clicked and typed your password, change your bank password immediately from your official banking app.' || char(10) ||
    'Call the official customer service number printed on the back of your debit or credit card.' || char(10) ||
    'Review recent transactions and enable app-based multi-factor authentication.',
    'https://ftc.gov/reportfraud'
),
(
    'amazon-order-scam',
    'Fake Amazon Order & Account Scam',
    'Messages claiming an expensive order was placed on your Amazon account or that your Prime membership is suspended.',
    'Scammers send fake order confirmations for high-ticket electronics or claim your account is locked for suspicious activity. Their goal is to make you call a fake support number or sign into a phishing site so they can capture your credentials, payment card, or remote access to your device.',
    'Lists an expensive purchase you never made with a "cancel order" link or phone number' || char(10) ||
    'Uses generic greetings like "Dear Customer" instead of your name' || char(10) ||
    'Pushes you to install remote-control software or buy gift cards to fix a billing issue',
    'If you clicked a link, close the tab and sign in directly through amazon.com or the official app to check real orders.' || char(10) ||
    'If you entered your login info, change your Amazon password immediately and sign out of all devices.' || char(10) ||
    'Contact your card issuer if you entered payment details on the linked page.',
    'https://ftc.gov/reportfraud'
),
(
    'toll-road-text-scam',
    'Unpaid Toll Road Text Scam',
    'Texts claiming you owe a small unpaid highway toll (such as E-ZPass, SunPass, or FasTrak) and face fines or license suspension.',
    'These text campaigns copy regional US toll agency branding and claim an overdue balance of just a few dollars. Clicking the link takes you to a lookalike payment form designed to steal your credit card number, expiration date, and security code.',
    'Threatens late fees, collection action, or driver''s license suspension over a tiny balance' || char(10) ||
    'Uses a non-official domain name or country-code web address instead of your state''s toll portal' || char(10) ||
    'Arrives as an unsolicited text even if you have not driven on a toll road recently',
    'If you clicked the link without entering data, close your browser and clear recent tabs.' || char(10) ||
    'If you entered card or bank details, contact your card issuer immediately to cancel the card and watch for unauthorized charges.' || char(10) ||
    'Check real toll balances only by visiting your state agency''s official website directly.',
    'https://ftc.gov/reportfraud'
),
(
    'tech-support-popup',
    'Fake Tech Support Alert & Popup Scam',
    'Full-screen browser warnings or emails claiming your computer has a virus or your security subscription just auto-renewed.',
    'Scammers trigger alarming browser popups with loud beeps or send emails claiming a several-hundred-dollar antivirus renewal. They urge you to call a toll-free number, then convince you to install remote desktop software so they can steal data or demand payment to "fix" fake problems.',
    'Displays flashing virus warnings or claims your Windows/Apple device is locked' || char(10) ||
    'Pressures you to call an urgent support phone number right away' || char(10) ||
    'Asks for remote screen access or payment via gift cards, wire transfer, or crypto',
    'If you clicked a popup, force-close your browser (Alt+F4 on Windows or Cmd+Q on Mac) rather than clicking inside the alert.' || char(10) ||
    'If you installed remote access software, disconnect from the internet, uninstall the remote tool, and run a trusted antivirus scan.' || char(10) ||
    'Change passwords for banking and email from a clean device, and contact your bank if you paid.',
    'https://ftc.gov/reportfraud'
),
(
    'romance-scam',
    'Online Romance & Emergency Money Scam',
    'Online matches who quickly profess deep affection, avoid meeting in person, and eventually ask for money or crypto.',
    'Scammers build fake profiles on dating apps or social media and spend weeks gaining trust. Once an emotional bond forms, they invent sudden travel emergencies, medical bills, or lucrative crypto investing tips and ask you to send funds through untraceable methods.',
    'Moves quickly from a dating app to private texts while refusing live video calls' || char(10) ||
    'Claims to work overseas, on an oil rig, or in the military with sudden financial emergencies' || char(10) ||
    'Requests money via gift cards, wire transfers, or cryptocurrency wallets',
    'Stop sending money or sharing financial details right away, even if they threaten to end contact.' || char(10) ||
    'If you clicked links to a fake trading platform or shared bank info, alert your bank immediately and change compromised passwords.' || char(10) ||
    'Block the account on the platform and talk with a trusted friend or family member for support.',
    'https://ftc.gov/reportfraud'
),
(
    'gift-card-scam',
    'Gift Card Payment Scam',
    'Any text, email, or call—even pretending to be your boss, friend, or agency—asking you to buy gift cards and share the PINs.',
    'Scammers impersonate coworkers, executives, clergy, or government officials and claim an urgent need for Apple, Google Play, Steam, or retail gift cards. Once you scratch off the back and read or photograph the redemption code, the money is spent within minutes and cannot be reversed.',
    'Asks you to purchase gift cards for a client, fee, fine, or emergency' || char(10) ||
    'Tells you to keep the request confidential or stay on the phone while buying the cards' || char(10) ||
    'Claims a legitimate company, utility, or government agency accepts gift cards',
    'Do not buy the gift cards or share any card numbers or PINs.' || char(10) ||
    'If you already shared the codes, contact the gift card issuer''s fraud department immediately with your receipt—some funds can occasionally be frozen if unspent.' || char(10) ||
    'Report the impersonation to your employer (if workplace-related) and to the FTC.',
    'https://ftc.gov/reportfraud'
),
(
    'fake-invoice-email',
    'Fake Renewal & Invoice Email Scam',
    'Emails or PDFs claiming you were charged hundreds of dollars for a software renewal or subscription you never bought.',
    'Scammers send convincing invoices using logos of antivirus, streaming, or cloud companies and state that your card was already charged. Unlike standard phishing links, many fake invoices provide a phone number to "dispute" the charge—leading to a call center that steals bank details or demands a fake refund.',
    'Claims an automatic charge of $300–$600 is pending unless you call within 24 hours' || char(10) ||
    'Includes a PDF attachment or a prominent customer service phone number in the body' || char(10) ||
    'Uses a free webmail sender address (such as Gmail or Outlook) instead of an official corporate domain',
    'If you clicked a link or opened an attachment, do not sign in or run downloaded files—run a malware check if a file opened.' || char(10) ||
    'Check your real bank or credit card statement independently; in most cases, no charge ever occurred.' || char(10) ||
    'If you called and shared banking info or remote access, contact your bank immediately.',
    'https://ftc.gov/reportfraud'
),
(
    'social-security-impersonation',
    'Social Security Suspension Scam',
    'Calls or messages claiming your Social Security number was suspended or linked to a crime and requires immediate action.',
    'Impersonators pose as Social Security Administration (SSA) officers and claim your SSN has been frozen or flagged for suspicious activity. They try to scare you into confirming your full SSN or moving your savings into gift cards or crypto "for safekeeping."',
    'Claims your Social Security number is suspended or canceled' || char(10) ||
    'Threatens arrest or seizure of your bank accounts unless you act immediately' || char(10) ||
    'Asks you to withdraw cash or buy gift cards/crypto to protect your funds',
    'Hang up or stop replying—the real SSA never suspends Social Security numbers or demands urgent payments.' || char(10) ||
    'If you clicked a link and entered your SSN, visit IdentityTheft.gov and place a free credit freeze at Equifax, Experian, and TransUnion.' || char(10) ||
    'Report Social Security impersonation to oig.ssa.gov as well as the FTC.',
    'https://ftc.gov/reportfraud'
),
(
    'crypto-investment-scam',
    'Guaranteed-Return Crypto Scam',
    'Messages or social posts promising risk-free cryptocurrency profits, secret trading groups, or doubled deposits.',
    'Fraudsters lure victims via texts, social media DMs, or "wrong number" chats into fake crypto trading apps. Initial small gains appear real on a rigged dashboard, encouraging larger deposits until the platform freezes withdrawals and demands extra "tax" or "unlock" fees.',
    'Promises guaranteed daily or weekly profits with zero risk' || char(10) ||
    'Directs you to download an unfamiliar trading app or send crypto to a private wallet' || char(10) ||
    'Demands extra fees or taxes before you can withdraw your supposed earnings',
    'Do not send any additional money or "withdrawal taxes"—legitimate platforms do not require upfront deposits to release funds.' || char(10) ||
    'If you connected a crypto wallet to a suspicious site, revoke token approvals and move remaining funds to a fresh wallet.' || char(10) ||
    'Report the wallet addresses and transaction hashes to your exchange, local police, and ic3.gov.',
    'https://ftc.gov/reportfraud'
),
(
    'zelle-cashapp-payment-scam',
    'Peer-to-Peer Payment Reversal Scam',
    'Messages claiming someone sent you money by mistake on Zelle, Cash App, or Venmo, or asking for a fee to upgrade your account.',
    'Scammers either send a fake payment confirmation email claiming you must pay an "upgrade fee" to receive funds, or they use a stolen card to send money and pressure you to send it back before the fraudulent transfer gets reversed—leaving you out the money you sent.',
    'Claims you must pay a fee to unlock a business account on Zelle, Venmo, or Cash App' || char(10) ||
    'Buyer or stranger asks you to refund an "accidental" overpayment right away' || char(10) ||
    'Sends payment confirmation screenshots or emails from non-official domains',
    'If you clicked a link in a fake payment email, close it and check your actual balance inside the official app.' || char(10) ||
    'If you sent money or entered your login credentials, change your app password immediately and contact the app''s support and your bank.' || char(10) ||
    'Never send money back to a stranger—let the payment platform handle any genuine dispute.',
    'https://ftc.gov/reportfraud'
),
(
    'two-factor-otp-hijack',
    'One-Time Passcode (OTP) Hijack Scam',
    'Messages or calls tricking you into sharing a 6-digit verification code sent to your phone.',
    'An attacker tries to log into your bank, email, or marketplace account using leaked passwords or a password reset, which triggers a real 6-digit SMS code to your phone. They immediately text or call pretending to be support—or a buyer verifying you are real—and ask you to send back that code.',
    'Asks you to text back, read aloud, or type a 6-digit code into a linked form' || char(10) ||
    'Claims the code is needed to verify your identity on Craigslist, Facebook Marketplace, or banking support' || char(10) ||
    'Arrives right after an unexpected login or password-reset alert',
    'If you shared a code or typed it into a link, immediately change your password on the real account and review active sessions.' || char(10) ||
    'Check your account recovery email, phone number, and forwarding rules for unauthorized changes.' || char(10) ||
    'Switch from SMS codes to an authenticator app where supported.',
    'https://ftc.gov/reportfraud'
),
(
    'lottery-sweepstakes-scam',
    'Fake Lottery & Sweepstakes Winner Scam',
    'Notices congratulating you on winning a large cash prize, car, or grant—if you pay taxes or processing fees first.',
    'Scammers tell you that you won a sweepstakes you never entered, then ask for upfront payments via wire, prepaid cards, or gift cards to cover "customs, insurance, or taxes." Real lotteries and legitimate sweepstakes never require winners to pay a fee up front.',
    'Congratulates you on winning a contest or government grant you never applied for' || char(10) ||
    'Requires an upfront processing, shipping, or tax payment before releasing winnings' || char(10) ||
    'Tells you to keep your win secret until the transfer clears',
    'If you clicked a link and entered personal information, do not pay any follow-up fees.' || char(10) ||
    'If you shared your bank account or SSN, alert your bank and monitor your credit reports.' || char(10) ||
    'Block the sender and report the prize scam to the FTC.',
    'https://ftc.gov/reportfraud'
),
(
    'medicare-benefit-scam',
    'Fake Medicare Card & Benefit Scam',
    'Calls, texts, or emails offering a new plastic or chip-enabled Medicare card, free medical gear, or bonus benefits.',
    'Fraudsters target older adults by claiming Medicare is issuing updated cards or canceling coverage unless you confirm your Medicare ID, date of birth, and bank routing number. Stolen Medicare numbers are used to submit fraudulent medical claims.',
    'Claims you must confirm your Medicare number to receive a new card or keep coverage' || char(10) ||
    'Offers free back braces, genetic testing kits, or cash rebates in exchange for personal info' || char(10) ||
    'Pressures you over the phone or via text link without mailing an official notice',
    'If you clicked a link or shared your Medicare ID, call 1-800-MEDICARE (1-800-633-4227) right away to report potential misuse.' || char(10) ||
    'Review your Medicare Summary Notices for services or equipment you never received.' || char(10) ||
    'Alert your bank immediately if you shared banking or card numbers.',
    'https://ftc.gov/reportfraud'
),
(
    'student-loan-relief-scam',
    'Fake Student Loan Forgiveness Scam',
    'Messages promising instant federal student loan forgiveness or lower payments if you pay an enrollment fee or share your FSA ID.',
    'Scammers charge hundreds of dollars for free federal programs—or trick borrowers into handing over their Federal Student Aid (FSA) login so they can take over the account and vanish after collecting monthly "processing" payments.',
    'Promises immediate or guaranteed loan cancellation if you act before a fake deadline' || char(10) ||
    'Charges an upfront or monthly service fee for federal loan relief' || char(10) ||
    'Asks for your Federal Student Aid (FSA) username and password',
    'If you entered your FSA ID on a suspicious link, change your password immediately at studentaid.gov.' || char(10) ||
    'If you paid a fee by card or bank transfer, contact your bank to dispute the charge and stop recurring debits.' || char(10) ||
    'Manage federal loans exclusively through studentaid.gov and your official loan servicer.',
    'https://ftc.gov/reportfraud'
),
(
    'utility-shutoff-scam',
    'Urgent Utility Shutoff Threat Scam',
    'Texts or calls threatening to shut off your electricity, water, or gas within hours unless you pay immediately.',
    'Impersonators spoof local power, gas, or water utilities and claim a technician is already on the way to disconnect service due to a missed bill. The urgency stops victims from checking their real utility account before paying via wire, payment app, or gift card.',
    'Threatens same-day power or water disconnection within 1–2 hours' || char(10) ||
    'Demands payment through Zelle, Cash App, Bitcoin ATMs, or prepaid gift cards' || char(10) ||
    'Gives a callback number or payment link that differs from your monthly paper or portal bill',
    'If you clicked a payment link, close it and log into your utility company''s official portal directly.' || char(10) ||
    'If you already paid via card or payment app, contact your bank or payment provider immediately to report fraud.' || char(10) ||
    'Real utilities send written disconnect notices by mail before shutting off service.',
    'https://ftc.gov/reportfraud'
),
(
    'rental-housing-scam',
    'Fake Apartment & Rental Deposit Scam',
    'Too-good-to-be-true rental listings asking for an application fee or security deposit before you can tour the property.',
    'Scammers copy photos from real estate listings and repost them at below-market rent. When you inquire, they claim to be traveling out of state for charity or work and urge you to wire a deposit or application fee to get the keys mailed to you.',
    'Rent is far below similar homes in the same neighborhood' || char(10) ||
    'Landlord claims to be out of the country and cannot show the inside in person' || char(10) ||
    'Requests a deposit via wire transfer, Zelle, gift cards, or crypto before you sign a verified lease',
    'Stop communicating if they refuse an in-person tour or demand non-refundable digital payments upfront.' || char(10) ||
    'If you submitted an ID, SSN, or fee on a linked rental form, contact your bank and monitor your credit.' || char(10) ||
    'Report the listing to the platform where you found it as well as the FTC.',
    'https://ftc.gov/reportfraud'
),
(
    'grandparent-emergency-scam',
    'Family Emergency Impersonation Scam',
    'Urgent messages or calls claiming a grandchild or relative is in jail, injured, or stranded and needs cash right away.',
    'Using details gleaned from social media—or cloned voice snippets—scammers pose as a distressed relative, lawyer, or police officer. They beg you to wire bail money or buy gift cards immediately and plead with you not to tell their parents.',
    'Claims a loved one was arrested or in a crash and cannot speak clearly' || char(10) ||
    'Insists on absolute secrecy ("please don''t tell Mom and Dad")' || char(10) ||
    'Demands immediate payment by wire transfer, courier cash pickup, crypto, or gift cards',
    'Pause and call your family member directly using their real saved phone number—never the number in the message.' || char(10) ||
    'If you clicked a link or sent money, contact your bank or wire provider immediately to attempt a recall.' || char(10) ||
    'Report the incident to local law enforcement and the FTC.',
    'https://ftc.gov/reportfraud'
)
ON CONFLICT(slug) DO UPDATE SET
    title = excluded.title,
    summary = excluded.summary,
    how_it_works = excluded.how_it_works,
    common_red_flags = excluded.common_red_flags,
    what_to_do = excluded.what_to_do,
    report_url = excluded.report_url;


