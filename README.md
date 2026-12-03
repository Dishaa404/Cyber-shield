# CyberShield

**CyberShield** is a browser-based cyber threat analyzer designed to help people recognize suspicious SMS messages, WhatsApp texts, emails, URLs, APK downloads, and remote-access requests.

It combines rule-based text analysis, URL inspection, and practical cyber-awareness guidance in a single lightweight interface. No message is sent to a server: analysis happens locally in the browser.

![Platform](https://img.shields.io/badge/platform-Web-2563eb)
![React](https://img.shields.io/badge/React-19-61dafb)
![Vite](https://img.shields.io/badge/Vite-6-646cff)
![Tests](https://img.shields.io/badge/tests-Node_Test_Runner-success)

---

## What CyberShield Can Detect

### 1. Phishing and social engineering

CyberShield looks for common attempts to steal credentials or money, including:

- Artificial urgency and artificial deadlines
- KYC, account, PAN, or SIM suspension threats
- Fake utility disconnection warnings
- Requests for OTPs, CVVs, passwords, or UPI PINs
- QR-code and “receive money” traps
- Prize, lottery, cashback, and refund bait
- Telegram/task-job scams
- Unverified calls to action and personal contact numbers

### 2. Digital arrest scams

The analyzer recognizes scripts that impersonate police or government agencies and use intimidation, isolation, or fake legal threats:

- CBI, Police, NCB, ED, TRAI, Customs, or court impersonation
- Seized parcel or fake drug/drug-smuggling claims
- Aadhaar and money-laundering allegations
- Demands to remain on Skype or WhatsApp video
- Instructions not to disconnect or tell family members
- False RBI verification, safe escrow, clearance, or bail deposits

### 3. Malicious applications

CyberShield flags signals associated with spyware, banking trojans, and scam apps:

- `.apk` downloads and sideloading instructions
- Unknown-source installation prompts
- Requests to install AnyDesk, TeamViewer, QuickSupport, RustDesk, or similar tools
- Screen-sharing or remote-access codes
- Accessibility, SMS, notification, contacts, overlay, or Device Admin permission requests
- Play Protect bypass instructions
- Predatory loan and fake investment apps

### 4. Deceptive URL patterns

The URL inspector checks for:

- Raw IP addresses
- Punycode domains using `xn--`
- URL shorteners
- High-risk or frequently abused top-level domains
- Excessive subdomains
- Brand names on unofficial domains
- Character-substituted or lookalike brand names
- Direct executable or application downloads
- Sensitive HTTP login and verification links
- `@` credential-obfuscation syntax
- Malformed or obfuscated URL structures

Official domains are checked against a built-in allowlist. Links such as `cybercrime.gov.in` are recognized as verified where applicable.

---

## Application Features

### Risk analyzer

Paste an SMS, WhatsApp message, email, URL, or app-install prompt into the text area. The analyzer returns:

- A risk score from `0` to `100`
- A risk label: **Low**, **Medium**, **High**, or **Critical**
- The likely primary threat
- A plain-language verdict
- A category-by-category signal breakdown
- Individual detected indicators with point values
- Highlighted trigger words and phrases
- Separate URL inspection details
- Recommended next steps
- A copyable security report

Keyboard shortcut: press **Ctrl+Enter** or **Cmd+Enter** to analyze the current text.

### Sample scenarios

The analyzer includes ready-made examples for:

- Phishing SMS
- Digital arrest scams
- Malicious APK requests
- UPI and electricity scams
- A benign message

### URL deep inspector

When a result contains a URL, CyberShield displays:

- The parsed domain
- HTTPS or HTTP status
- Verified-domain status
- The number of URL red flags
- The specific reason each URL was flagged

### Recent checks

The five most recent unique checks are stored in browser `localStorage`. Reopening an entry reruns the same sample so it can be inspected again.

Recent checks can be cleared from the interface.

### Threat guide

A dedicated guide explains three major threats:

- Phishing and deceptive URLs
- Digital arrest scams
- Malicious applications

Each section contains a summary, common red flags, and a practical response.

### Practice quiz

The practice quiz presents five realistic scenarios covering phishing, digital arrest coercion, malicious apps, UPI fraud, and legitimate messages.

It provides immediate feedback and a final score.

### Local and private

Text stays on the user's device while the analyzer runs. CyberShield does not send message content to an API, database, or external analysis service.

Browser storage is limited to the recent-check history.

---

## How the Risk Score Works

CyberShield is a rule-based detector, not a machine-learning or reputation service.

1. Text rules add points for known scam language.
2. URL rules add points for deceptive or suspicious URL features.
3. Category totals are calculated for:
   - Phishing
   - Deceptive URLs
   - Digital arrest tactics
   - Malicious app signals
4. Total category points are converted into a score from `0` to `100`.
5. The app assigns a risk level:

| Score | Risk level |
|---:|---|
| 0–21 | Low |
| 22–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

Repeated matches for a rule can increase its points, while category and URL breakdown values are normalized for display.

> **This tool is for awareness and triage.** A low score does not prove that a message is safe, and a high score does not provide legal or forensic certainty. Always verify unexpected requests through an official website or phone number you already trust.

---

## Technology

- **React 19** — interface and state management
- **Vite 6** — development server and production build
- **Lucide React** — interface icons
- **Node.js test runner** — unit tests
- **Vanilla CSS** — responsive layout and styling
- **Browser APIs** — local storage and clipboard

The project has no backend or database.

---

## Project Structure

```text
cyber-shield/
├── index.html
├── package.json
├── vite.config.js
├── src/
│   ├── App.jsx                 # Interface, tabs, results, history, and quiz
│   ├── index.css               # Application styles
│   ├── main.jsx                # React entry point
│   └── engine/
│       └── analyzer.js         # Text rules, URL inspection, and scoring
└── tests/
    └── analyzer.test.js        # Analyzer unit tests
```

---

## Getting Started

### Requirements

- Node.js 18 or newer
- npm

### Install

From the project directory:

```bash
npm install
```

If a lockfile is present, reproducible installation is also supported with:

```bash
npm ci
```

### Start development server

```bash
npm run dev
```

Vite will print a local address, usually:

```text
http://localhost:5173/
```

To listen on a specific network interface:

```bash
npm run dev -- --host 127.0.0.1
```

### Run tests

```bash
npm test
```

The test suite covers empty input, phishing, digital arrest scripts, malicious apps, UPI/electricity scams, raw IP addresses, Punycode, URL allowlisting, and output metadata.

### Create a production build

```bash
npm run build
```

The built files are written to `dist/`.

### Preview the production build

```bash
npm run preview
```

---

## Example

```text
URGENT: Your SBI KYC is expired! Your account will be blocked within 2 hours.
Click here to verify PAN & OTP immediately:
http://sbi-kyc-update.xyz/login
```

This example is likely to score as **High** or **Critical** because it combines:

- Account suspension language
- Artificial urgency
- A request for PAN and OTP information
- A lookalike banking domain
- HTTP and sensitive verification patterns

---

## Reporting Real Incidents

In India, suspected cyber fraud can be reported through:

- National Cyber Crime Reporting Portal: **https://cybercrime.gov.in**
- National Cyber Crime Helpline: **1930**

For possible financial fraud, contact the relevant bank and block or freeze affected accounts or cards as soon as possible.

CyberShield does not replace emergency services, legal advice, or forensic investigation.

---

## Privacy and Limitations

CyberShield does:

- Run analysis entirely in the browser
- Parse URL metadata locally
- Store only the five most recent checks in local storage
- Work without API keys or server configuration

CyberShield does not:

- Visit or test external links
- Retrieve domain reputation or TLS information
- Verify a sender's identity
- Scan files or installed apps
- Confirm that a website is currently malicious
- Provide certainty or legal conclusions

Use the result as an additional safety signal, not as a substitute for verification.
