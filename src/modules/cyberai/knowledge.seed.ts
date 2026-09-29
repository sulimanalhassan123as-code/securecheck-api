/**
 * Cyber-Zero Guardian knowledge base seed.
 * This is the specialized "training data" for the Cyber AI: a curated,
 * Ghana-aware cybersecurity knowledge base that gets retrieved (RAG-style)
 * and injected into the model's context for every chat turn.
 */
export interface KbEntry {
  category: string;
  title: string;
  keywords: string;
  content: string;
}

export const SEED_KB: KbEntry[] = [
  {
    category: "Mobile Money Fraud",
    title: "MoMo (Mobile Money) Fraud Patterns and Defense",
    keywords: "momo, mobile money, fraud, scam, mtn, vodafone cash, telecom, transfer, ghana, agent, otp, code, pin, called, caller, phone call, staff, reversal",
    content:
      "Mobile money fraud is the most common cybercrime in Ghana. The main patterns are: (1) Fake agent calls claiming a wrong transfer landed in your account and pressuring you to dial a code that actually transfers YOUR money out. (2) MoMo reversal scams: a fraudster sends money 'by mistake' then calls claiming hardship and asks you to send it back, after which the original transfer is reversed and you lose the money you returned. (3) Promotional fraud: calls claiming you won a MoMo promotion and must pay a 'processing fee' or share a code received by SMS. (4) Vishing: callers posing as MTN/Vodafone/AirtelTigo staff asking you to confirm your PIN or the OTP code just sent to your phone. Defense: NEVER share your MoMo PIN or any OTP code with anyone, including people claiming to be telecom staff. Real staff never ask for PINs or codes. Never dial codes a stranger gives you over the phone. Treat any unexpected money landing in your wallet with suspicion - wait 48 hours before returning 'wrong transfers'. If fraud happens, report immediately to your telecom's fraud line (MTN: 100, Vodafone/Telecel: 110, AirtelTigo: 100) and the Ghana Police Cybercrime Unit.",
  },
  {
    category: "Identity Theft",
    title: "SIM Swap Attacks: How Criminals Take Over Your Phone Number",
    keywords: "sim swap, sim swap fraud, number porting, otp, two factor, sim card, registration, ghana",
    content:
      "A SIM swap attack is when a criminal registers a new SIM card with YOUR phone number, either through a corrupt agent or using leaked ID details. Your phone loses network, and every SMS - including banking OTPs and password reset codes - starts going to the attacker. Warning signs: your phone suddenly shows 'No Service' or 'SIM not registered' while your account settings are unchanged, and you did not travel or change SIMs. Prevention: use an official telecom shop with biometric verification for any SIM re-registration; register your SIM only with your national ID and keep your registration details current; enable app-based two-factor authentication (Google Authenticator, Authy) instead of SMS codes for email, banking and social media; add a port-free/security freeze on your line if your telecom supports it. Recovery: if your SIM loses service unexpectedly, call your telecom immediately from another phone, then change passwords on your email, bank, and social accounts in that order.",
  },
  {
    category: "Phishing",
    title: "Phishing: Recognizing and Defeating Fake Messages and Sites",
    keywords: "phishing, email, link, fake website, password, credential, login, sms, smishing, whatsapp link",
    content:
      "Phishing is when an attacker sends a message (email, SMS, WhatsApp) designed to trick you into clicking a link and entering your password, card details, or OTP on a fake site. Red flags: urgency and threats ('your account will be closed in 24 hours'), generic greetings, sender addresses that mimic a real domain but differ by one letter (securecheck.co vs securecheck.com), links whose real destination - visible by long-pressing on mobile - does not match the displayed text, and login pages reached from links instead of by typing the address yourself. Defense: never log in through links in messages - open the official app or type the address manually; check the exact domain before entering anything; never enter a password or OTP on a page you reached from an unsolicited message; use a password manager, which will refuse to autofill on fake domains; keep 2FA enabled. If you already entered credentials: change the password immediately, check account activity, and revoke unknown sessions. If card details were entered, freeze the card with your bank at once.",
  },
  {
    category: "Social Engineering",
    title: "Social Engineering: Manipulation Tactics and Countermeasures",
    keywords: "social engineering, manipulation, pretexting, trust, authority, urgency, phone call, whatsapp, impersonation, otp, staff, caller, called, code, fake call, impersonator, claimed to be",
    content:
      "Social engineering attacks the human, not the machine. Core tactics: authority (posing as police, bank staff, a boss, or MTN support), urgency ('act now or lose access'), reciprocity (offering a small gift or favor first), scarcity ('only 3 slots left'), and familiarity (referencing real details harvested from your social media). Countermeasures: slow down - urgency is the attacker's main weapon, so any pressure to act fast should itself raise suspicion; verify identity through a separate channel - hang up and call the official number yourself; never let anyone remotely control your phone or install apps like AnyDesk, TeamViewer or 'support' APKs at a stranger's request; limit what you post publicly (job, bank, family names make pretexts convincing); and create a family code word for verifying identity in emergencies involving loved ones' accounts.",
  },
  {
    category: "Passwords and Authentication",
    title: "Password Security and Multi-Factor Authentication Done Right",
    keywords: "password, weak password, reuse, breach, leaked, two factor, 2fa, mfa, otp, password manager, passkey",
    content:
      "Most account takeovers trace back to weak or reused passwords. The rules: use a unique password for every important account - criminals automatically try leaked passwords from one site on every other site (credential stuffing). Length beats complexity: four random common words is stronger than 'P@ssw0rd!23'. Never use names, birthdays, phone numbers, or football teams. Enable multi-factor authentication everywhere, preferring an authenticator app (Google Authenticator, Authy, Microsoft Authenticator) or passkeys over SMS codes, because SIM swaps defeat SMS. Use a reputable password manager to generate and store them all. Check your email at haveibeenpwned.com to see which breaches already expose you, and change those passwords first. Never share passwords or OTPs with anyone - support staff never need them.",
  },
  {
    category: "Ransomware",
    title: "Ransomware: Prevention, Response, and the Truth About Paying",
    keywords: "ransomware, encrypt, locked files, bitcoin, pay ransom, backup, restore, cryptolocker",
    content:
      "Ransomware encrypts your files and demands payment for the key. Prevention: keep the operating system and all software updated; do not open attachments or links in unexpected emails - fake invoices, CVs, and delivery notices are the top infection route; use one admin account for work and a standard account daily, so malware inherits fewer rights; and maintain offline, versioned backups - an external drive that stays disconnected, plus cloud storage with file history. The 3-2-1 rule: 3 copies, 2 different media, 1 kept offline. If infected: disconnect from Wi-Fi/network immediately to stop spread, do NOT pay - payment funds the industry, marks you as a payer for future attacks, and roughly a third of payers never recover usable data; instead identify the strain (NoMoreRansom.org has free decryptors for older families), restore from clean backups, and report to the Ghana Police Cybercrime Unit and your bank if financial data was exposed.",
  },
  {
    category: "Malware",
    title: "Malware on Android and PC: Types, Signs, and Removal",
    keywords: "malware, virus, trojan, spyware, adware, android, apk, sideload, infected, slow phone, battery drain",
    content:
      "Common malware types: trojans (fake useful apps that steal data or subscriptions), spyware/stalkerware (silently reads messages, location, and calls - often installed physically by someone with device access), adware (floods notifications with ads), banking trojans (overlay fake login screens over real banking apps), and cryptominers (drain battery and performance). Infection signs: unexplained battery drain, slow performance, apps you never installed, intrusive pop-ups, data usage spikes, contacts receiving messages you did not send, or banking app behavior that feels 'off'. Android specifics: most Android malware comes from APKs installed outside the Play Store - be extremely careful with 'modified', 'free data', ' cracked', or loan apps shared on WhatsApp; Android blocks installation of unknown apps by default precisely because of this. Removal: uninstall recently installed suspicious apps, boot into Safe Mode if needed, uninstall device admin rights granted to unknown apps, run a scan from Play Protect or Malwarebytes, and factory reset if spyware is confirmed. Afterward, change passwords from a clean device.",
  },
  {
    category: "Web Security",
    title: "OWASP Top 10 Web Vulnerabilities Explained Simply",
    keywords: "owasp, top 10, injection, xss, broken access control, ssrf, misconfiguration, vulnerability, web app, sql injection",
    content:
      "The OWASP Top 10 is the industry's list of the most critical web application vulnerabilities. (1) Broken Access Control: users can reach data that is not theirs (e.g., changing /user/123 to /user/124 shows another person's account) - fix by enforcing server-side authorization on every request. (2) Cryptographic Failures: passwords, tokens, or personal data stored or transmitted unencrypted, or using weak algorithms like MD5/SHA1 for passwords - use bcrypt/argon2 and HTTPS everywhere. (3) Injection: untrusted input reaches a database or command interpreter - SQL injection is the classic: fix with parameterized queries, never string concatenation. (4) Insecure Design: missing rate limits, no step-up auth for sensitive actions. (5) Security Misconfiguration: default credentials, verbose errors, exposed admin panels or debug endpoints. (6) Vulnerable Components: outdated libraries and frameworks - keep them patched. (7) Authentication Failures: weak password policies, no 2FA, predictable reset links. (8) Integrity Failures: unsigned updates, unverified dependencies. (9) Logging Failures: no audit trail to detect or investigate breaches. (10) SSRF: the server fetches attacker-controlled URLs, reaching internal services. Developers: use parameterized queries, output encoding, server-side authorization, and dependency scanning.",
  },
  {
    category: "Incident Response",
    title: "Incident Response: What to Do First When You Are Hacked",
    keywords: "hacked, compromised, incident response, breached, account taken, what to do, recovery, first steps",
    content:
      "When an account or device is compromised, order matters. Step 1: Disconnect the attacker's access - change the password of the affected account FIRST, from a device you trust is clean. Step 2: Check and revoke active sessions and connected devices (Google: myaccount.google.com/security; Facebook: Security and Login; WhatsApp: Linked Devices). Step 3: Check recovery options - attackers add their own email/phone as the 'recovery' contact so they can get back in; remove anything you do not recognize. Step 4: Change passwords on other accounts that shared the same or similar password. Step 5: Enable 2FA on everything. Step 6: Notify and document - report payment compromises to your bank immediately to stop transactions, report to the platform, and file a report with the Ghana Police Cybercrime Unit (police.gov.gh) keeping screenshots and dates as evidence. For devices: back up data, scan, and reset if needed. Staying calm and working through this checklist beats panic every time.",
  },
  {
    category: "Network Security",
    title: "Public Wi-Fi and Home Network Security",
    keywords: "wifi, wi-fi, public network, hotspot, router, password, wpa2, wpa3, https, vpn, man in the middle",
    content:
      "Public Wi-Fi risks: on open networks (no password), anyone nearby can watch unencrypted traffic, run 'evil twin' hotspots with the same name as a real one, or launch man-in-the-middle attacks. On public Wi-Fi: avoid banking and password logins where possible; prefer mobile data (more isolated) for sensitive tasks; confirm the exact hotspot name with staff; look for HTTPS padlocks - modern sites encrypt content even on hostile networks; and be aware that 'Free_Airport_WiFi_2' is how evil twins get you. Home network: change the router's default admin password immediately (admin/admin is on every attack list); use WPA3 or WPA2-AES encryption, never open or WEP; disable WPS (the push-button setup is brute-forceable); keep router firmware updated; create a guest network for visitors and smart devices so a compromised IoT gadget cannot reach your computers; and disable remote administration unless you truly need it.",
  },
  {
    category: "Online Scams",
    title: "Romance, Job, and Investment Scams: Ghana-Specific Patterns",
    keywords: "romance scam, job scam, investment, ponzi, forex, crypto, doubler, yahoo boy, sakawa, telegram, whatsapp, job offer, interview fee",
    content:
      "The dominant scam families targeting Ghanaians: (1) Job scams - 'pay a registration/interview fee', or a Telegram job that starts with small paid tasks then demands bigger 'deposments' to unlock your earnings; no real employer charges fees to hire you. (2) Investment fraud - forex/crypto 'account managers' showing fake profit dashboards, Ponzi schemes paying early investors with later deposits, and Telegram/WhatsApp 'doublers' that vanish after the first wave; guaranteed high returns with no risk do not exist, and anyone trading your money privately is either a fraudster or unlicensed. (3) Romance scams - a fast-moving online relationship that never allows video calls or meetings, followed by requests for money (medical emergencies, customs fees, visas). (4) Sakawa-style recruitment - offers of easy money that actually recruit you into fraud itself, endangering you legally. Golden rules: if it needs your money for you to receive money, it is a scam; meet in person or on live video before feelings or funds are committed; verify companies through official registries; and never pay to get paid.",
  },
  {
    category: "Email Security",
    title: "Email Security for Individuals and Small Business",
    keywords: "email security, spoofing, spam, business email compromise, bec, invoice fraud, forward rule, spam filter, dmarc",
    content:
      "Key email threats: spoofing (forged sender addresses - easy to fake without SPF/DMARC checks), Business Email Compromise (BEC - attackers hack or impersonate a supplier's email and send a real-looking invoice with changed bank details; Ghanaian businesses lose heavily to this), and malicious forward rules (attackers who access your mailbox silently add a forwarding rule to spy on you even after you change your password). Protections: treat any bank-detail change on an invoice as suspicious - verify by calling the supplier on their known number before paying; check the sender's full address, not just the display name; never email passwords or ID documents; for businesses: enable SPF, DKIM, and DMARC records so spoofed mail gets rejected, turn on 2FA for all staff, and periodically review mailbox forwarding rules and app permissions. If your email is hacked, change the password, revoke app passwords, delete unknown forwarding rules and filters, and warn your contacts.",
  },
  {
    category: "Device Security",
    title: "Securing Your Android Phone Like a Professional",
    keywords: "android security, phone security, screen lock, biometric, encryption, find my device, updates, permissions, play protect",
    content:
      "Baseline hardening for an Android phone: (1) Use a strong screen lock - fingerprint plus a 6+ digit PIN (avoid patterns, which leave smudge traces). (2) Enable encryption - all modern Androids encrypt by default once a PIN is set, making stolen data unreadable. (3) Install updates quickly - monthly security patches close real exploits; check Settings > System > System update. (4) Audit app permissions: Settings > Privacy > Permission manager - a flashlight app does not need SMS, contacts, or location; deny 'always' location to anything that does not need it, and prefer 'only while using'. (5) Install only from Play Store or trusted vendors; if you must sideload an APK, verify its source. (6) Enable Google Find My Device and test it once - it locates, locks, and wipes the phone remotely. (7) Turn on Play Protect scanning. (8) Disable 'install unknown apps' permissions for browsers and WhatsApp. (9) Lock your SIM with a PIN (Settings > Security > SIM lock) so a stolen SIM cannot be used in another phone. (10) Review 'Linked devices'/'Signed-in apps' quarterly and remove anything stale.",
  },
  {
    category: "Privacy and Data Protection",
    title: "Digital Privacy and Ghana's Data Protection Act Basics",
    keywords: "privacy, data protection, gdpr, data commission, personal data, consent, oversharing, location tracking, metadata",
    content:
      "Privacy is security's foundation - every detail you expose is intelligence for a future attack. Practical privacy: lock down social media (set profiles/friends lists to private; remember that your birth date, school, and mother's name answer most security questions - so use fake answers stored in a password manager); be careful with public Wi-Fi and stalkerware; review app location permissions and deny microphone access to apps that do not need it; use privacy-respecting browsers with tracker blocking for sensitive browsing. For Ghanaian businesses: Act 843 (the Data Protection Act, 2012) requires registration with the Data Protection Commission when you process personal data, consent for collection, purpose limitation, and reasonable security measures - so collecting customer data also creates legal duties, and a leak can carry both legal liability and reputational damage. When a service asks for an ID or MoMo number unnecessarily, ask why - minimize what you hand out; data you never shared cannot be leaked.",
  },
  {
    category: "OSINT",
    title: "OSINT for Personal Defense and Verification",
    keywords: "osint, open source intelligence, verify, background check, reverse image search, metadata, footprint",
    content:
      "OSINT (open source intelligence) is the defensive skill of verifying people and offers using publicly available information. Defensive uses: run a reverse image search (Google Lens, TinEye) on any profile picture from a stranger asking for money - romance scammers reuse stolen photos, and one search often exposes the fake identity; search the person's exact name plus 'scam' or 'fraud'; check that a company exists via the Registrar General's Department or the official registry; and inspect email addresses against breach databases at haveibeenpwned.com. Reducing your own OSINT footprint: search your name and phone number to see what is public; remove old posts that reveal your address, workplace, or daily routine; turn off automatic location sharing on social apps; and remember that a screenshot of your screen often contains metadata like time, battery, and app state. The same skills investigators use to catch fraudsters will tell you in ten minutes whether an offer is real.",
  },
  {
    category: "Crypto Safety",
    title: "Cryptocurrency Scams and Wallet Security",
    keywords: "crypto, bitcoin, usdt, wallet, seed phrase, private key, exchange, binance, ponzi, airdrop",
    content:
      "Crypto removes banks - which means it also removes fraud reversal, so the rules are stricter. Wallet security: your seed phrase (12-24 words) IS the wallet - anyone who reads it owns your funds, so never type it into any website (no legitimate service ever asks for it), never store it in a screenshot, chat, or email, and write it on paper stored in two secure places; anyone 'helping you set up' a wallet who asks for the seed phrase is stealing from you. Recognized scam patterns: 'account managers' trading your deposit, recovery scams that target previous victims and ask an 'unlock fee', fake airdrops or giveaways requiring you to send crypto first (real airdrops never take money), fake exchanges and trading apps with fabricated dashboards, and investment groups where withdrawal is refused until a 'tax' is paid. Verification habits: check URLs character by character (phishing clones of Binance/MetaMask are epidemic), use official app stores only, and test withdrawals with small amounts first. If it promises fixed daily returns, treat it as a Ponzi - treat it as gone.",
  },
  {
    category: "Business Security",
    title: "Cybersecurity Essentials for Small Business",
    keywords: "business, sme, company security, staff training, insider threat, backup, policy, payment verification, invoice",
    content:
      "Small businesses are attacked precisely because they assume they are too small to matter. The affordable essentials: (1) 2FA on the business email, banking, and social accounts - business email compromise is the number one loss driver. (2) Payment verification - a call-back rule for every bank detail change or urgent payment request, because invoice fraud attacks the trust between you and known suppliers. (3) Backups with the 3-2-1 rule (3 copies, 2 media, 1 offline) tested by actually restoring once. (4) Staff awareness - most breaches start with one employee clicking one link; brief the team on phishing, MoMo fraud, and 'never share OTP' rules, and verify identities before acting on urgent requests (attackers impersonate the boss on WhatsApp). (5) Access control - staff accounts get only what they need; former staff lose access the day they leave. (6) Patching - update Windows, Office, browsers, and the website's CMS/plugins. (7) A simple incident plan: who to call, who freezes the bank account, where backups live, and who reports to the Cybercrime Unit. Security is a process, not a product.",
  },
];
