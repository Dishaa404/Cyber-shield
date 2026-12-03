/**
 * CyberShield Risk Analysis Engine
 * Evaluates suspected text, links, and app references for:
 *  - Known phishing patterns & high-risk keywords (banking, KYC, utility, job/task, UPI collect)
 *  - Deceptive / lookalike / malicious URLs
 *  - Digital arrest scam tactics
 *  - Malicious application & remote-access indicators
 */

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'loan',
  'win', 'icu', 'buzz', 'vip', 'club', 'work', 'support', 'online',
  'site', 'shop', 'live', 'info', 'cc', 'pw', 'rest', 'cam',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'cutt.ly', 'is.gd',
  'ow.ly', 'shorturl.at', 'tiny.cc', 'goo.gl', 'buff.ly', 'rebrand.ly',
]);

const OFFICIAL_DOMAIN_ALLOWLIST = new Set([
  'sbi.co.in', 'onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'axisbank.com',
  'paytm.com', 'phonepe.com', 'paypal.com', 'amazon.in', 'amazon.com',
  'fedex.com', 'dhl.com', 'uidai.gov.in', 'incometax.gov.in', 'rbi.org.in',
  'cybercrime.gov.in', 'google.com', 'microsoft.com', 'apple.com',
  'whatsapp.com', 'netflix.com', 'github.com',
]);

const IMPERSONATED_BRANDS = [
  'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'paytm', 'phonepe', 'gpay',
  'paypal', 'amazon', 'flipkart', 'fedex', 'dhl', 'bluedart', 'indiapost',
  'rbi', 'uidai', 'aadhaar', 'pan', 'epfo', 'incometax', 'police', 'cbi',
  'ncb', 'customs', 'trai', 'whatsapp', 'netflix', 'microsoft', 'apple',
  'google', 'facebook', 'instagram', 'telegram', 'electricity', 'bescom', 'msedcl',
];

const LEETSPEAK_BRAND_PATTERNS = [
  { regex: /\b(paypa1|p[a@]yp[a@]l[-_.]?secure|paytm[-_.]?kyc)\b/i, label: 'Lookalike payment brand' },
  { regex: /\b(amaz0n|amz[-_.]?verify|g00gle|micr0soft|app1e|netf1ix)\b/i, label: 'Character-substituted brand' },
  { regex: /\b(sb1|sbi[-_.]?kyc|hdfc[-_.]?update|icici[-_.]?verify)\b/i, label: 'Spoofed banking identifier' },
];

const RULES = [
  // --- Phishing Patterns & Keywords ---
  {
    id: 'phish-urgency',
    category: 'phishing',
    severity: 'high',
    points: 18,
    regex: /\b(urgent|immediately|within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|act\s+now|last\s+warning|final\s+notice|expires?\s+today|suspended\s+today|tonight\s+at\s+\d+)\b/gi,
    label: 'Artificial urgency / pressure tactic',
    explanation: 'Attackers create panic so you act before verifying with the official organization.',
  },
  {
    id: 'phish-account-threat',
    category: 'phishing',
    severity: 'high',
    points: 20,
    regex: /\b(account\s+(will\s+be\s+)?(blocked|suspended|deactivated|frozen|terminated|closed)|kyc\s+(expired|pending|update|verification)|sim\s+(will\s+be\s+)?blocked|pan\s+card\s+suspended)\b/gi,
    label: 'Account / KYC suspension threat',
    explanation: 'Banks and telecom providers do not threaten instant suspension via generic links.',
  },
  {
    id: 'phish-utility-cutoff',
    category: 'phishing',
    severity: 'high',
    points: 22,
    regex: /\b(electricity\s+(power|connection|bill)\s+(will\s+be\s+)?(disconnected|cut\s+off)|power\s+will\s+be\s+disconnected|previous\s+month\s+bill\s+not\s+update)\b/gi,
    label: 'Fake utility disconnection threat',
    explanation: 'Utility scam SMS messages threaten same-night power disconnection to force quick calls or payments.',
  },
  {
    id: 'phish-credentials',
    category: 'phishing',
    severity: 'critical',
    points: 28,
    regex: /\b(share\s+(your\s+)?(otp|pin|cvv|password|upi\s+pin)|enter\s+(your\s+)?(otp|pin|cvv|upi\s+pin|card\s+details|netbanking)|verify\s+(your\s+)?(otp|pin|cvv|bank\s+account))\b/gi,
    label: 'Sensitive credential / OTP / UPI PIN request',
    explanation: 'Legitimate institutions never ask you to share or enter OTPs, CVVs, or UPI PINs to verify or receive money.',
  },
  {
    id: 'phish-upi-collect',
    category: 'phishing',
    severity: 'critical',
    points: 26,
    regex: /\b(enter\s+(your\s+)?(upi\s+)?pin\s+to\s+(receive|claim|get)|scan\s+(the\s+)?qr\s+(code\s+)?to\s+(receive|get)|accept\s+(the\s+)?collect\s+request\s+to\s+receive)\b/gi,
    label: 'UPI PIN / QR "receive money" trap',
    explanation: 'You never need to enter a UPI PIN or scan a QR code to receive money—doing so authorizes a debit.',
  },
  {
    id: 'phish-reward',
    category: 'phishing',
    severity: 'medium',
    points: 16,
    regex: /\b(congratulations|you\s+(have\s+)?won|lottery|cashback\s+reward|claim\s+(your\s+)?(prize|reward|refund|bonus)|unclaimed\s+refund)\b/gi,
    label: 'Too-good-to-be-true reward / refund lure',
    explanation: 'Unsolicited prize, lottery, or tax refund claims are common phishing hooks.',
  },
  {
    id: 'phish-task-job',
    category: 'phishing',
    severity: 'high',
    points: 20,
    regex: /\b(earn\s+₹?\s*\d{3,5}\s*(daily|per\s+day)|part[- ]?time\s+job\s+on\s+telegram|like\s+youtube\s+videos\s+and\s+earn|prepaid\s+task\s+bonus)\b/gi,
    label: 'Part-time / Telegram task scam lure',
    explanation: 'Task scams pay tiny initial rewards, then trap victims into depositing large "prepaid task" sums.',
  },
  {
    id: 'phish-generic-cta',
    category: 'phishing',
    severity: 'medium',
    points: 12,
    regex: /\b(click\s+(the\s+)?link\s+(below|here)|tap\s+here\s+to\s+verify|update\s+now\s+at|login\s+to\s+avoid|call\s+(our\s+)?officer\s+at\s+\+?91)\b/gi,
    label: 'Suspicious call-to-action / unverified contact',
    explanation: 'Directs you to an unverified link or personal phone number instead of official support.',
  },

  // --- Digital Arrest Scam Tactics ---
  {
    id: 'arrest-authority',
    category: 'digitalArrest',
    severity: 'critical',
    points: 28,
    regex: /\b(digital\s+arrest|cbi\s+(officer|headquarters|case)|narcotics\s+(control\s+bureau|department)|ncb\s+officer|enforcement\s+directorate|\bed\b\s+summon|cyber\s+crime\s+(cell|branch|police)|mumbai\s+police|delhi\s+police|trai\s+official|supreme\s+court\s+notice)\b/gi,
    label: 'Law enforcement / agency impersonation',
    explanation: 'Scammers pose as CBI, Police, NCB, ED, or TRAI officials to intimidate victims.',
  },
  {
    id: 'arrest-parcel',
    category: 'digitalArrest',
    severity: 'high',
    points: 24,
    regex: /\b(parcel\s+(seized|intercepted|held)|fedex\s+parcel|dhl\s+parcel|illegal\s+(drugs|passports?|mdma|contraband)|customs\s+(seized|clearance\s+issue)|aadhaar\s+(linked|used)\s+(to|in)\s+(money\s+laundering|crime|fraud)|pmla\s+case|fir\s+registered)\b/gi,
    label: 'Fake seized parcel / Aadhaar crime pretext',
    explanation: 'A hallmark Digital Arrest script claims a parcel with drugs or your Aadhaar is tied to money laundering.',
  },
  {
    id: 'arrest-video-isolation',
    category: 'digitalArrest',
    severity: 'critical',
    points: 30,
    regex: /\b(stay\s+on\s+(video\s+)?call|do\s+not\s+(disconnect|hang\s+up|tell\s+anyone|share\s+with\s+family)|skype\s+(interrogation|statement|verification)|whatsapp\s+video\s+call|keep\s+camera\s+on|recording\s+your\s+statement|under\s+surveillance|arrest\s+warrant|non[- ]?bailable\s+warrant)\b/gi,
    label: 'Video interrogation / isolation coercion',
    explanation: 'Indian law enforcement never conducts "digital arrests" or interrogations over Skype/WhatsApp video.',
  },
  {
    id: 'arrest-escrow-transfer',
    category: 'digitalArrest',
    severity: 'critical',
    points: 30,
    regex: /\b(rbi\s+(verification|escrow|safe)\s+account|transfer\s+(funds|money|amount)\s+(for|to)\s+(verification|clearance|bail)|court\s+verification\s+deposit|prove\s+innocence\s+by\s+paying)\b/gi,
    label: 'Fraudulent "verification / escrow" money demand',
    explanation: 'Police, courts, and the RBI never ask citizens to transfer money to verify innocence or clear cases.',
  },

  // --- Malicious Application Indicators ---
  {
    id: 'app-apk-sideload',
    category: 'maliciousApps',
    severity: 'critical',
    points: 30,
    regex: /\b([a-z0-9_-]+\.apk|install\s+(from\s+)?unknown\s+(sources|apps)|sideload|download\s+(the\s+)?apk|update\s+via\s+apk|modded\s+apk|cracked\s+app)\b/gi,
    label: 'APK sideload / untrusted app install',
    explanation: 'Installing .apk files outside official app stores bypasses security checks and often installs spyware or banking trojans.',
  },
  {
    id: 'app-remote-access',
    category: 'maliciousApps',
    severity: 'critical',
    points: 28,
    regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|airdroid|supremo|screen\s+shar(e|ing)\s+app|remote\s+access\s+app|share\s+(9|10)[- ]digit\s+code)\b/gi,
    label: 'Remote-access / screen-sharing app request',
    explanation: 'Scammers ask victims to install AnyDesk or TeamViewer to view OTPs and drain bank accounts.',
  },
  {
    id: 'app-permissions',
    category: 'maliciousApps',
    severity: 'high',
    points: 22,
    regex: /\b(accessibility\s+service|allow\s+sms\s+permission|read\s+sms|grant\s+notification\s+access|read\s+contacts|device\s+admin\s+permission|overlay\s+permission|disable\s+play\s+protect)\b/gi,
    label: 'High-risk Android permission / Play Protect bypass',
    explanation: 'Malicious apps request Accessibility, Notification, or SMS permissions and ask you to disable Google Play Protect.',
  },
  {
    id: 'app-loan-betting',
    category: 'maliciousApps',
    severity: 'high',
    points: 18,
    regex: /\b(instant\s+loan\s+app|no\s+cibil\s+loan|guaranteed\s+trading\s+app|vip\s+investment\s+app|install\s+this\s+app\s+for\s+kyc)\b/gi,
    label: 'Predatory / fake financial app lure',
    explanation: 'Unverified loan and trading apps harvest contacts and photos for extortion or steal deposits.',
  },
];

const URL_REGEX = /\b((?:https?:\/\/|www\.)[^\s<>"')]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|in|org|net|co\.in|gov\.in|xyz|top|tk|ml|ga|cf|gq|click|loan|win|icu|buzz|vip|club|info|ly|gy|co|io|app|apk)(?:\/[^\s<>"')]*)?)/gi;

function normalizeUrl(raw) {
  let cleaned = raw.replace(/[.,;!?)]+$/, '');
  if (!/^https?:\/\//i.test(cleaned)) {
    cleaned = 'http://' + cleaned;
  }
  return cleaned;
}

function getRootDomain(hostname) {
  const parts = hostname.toLowerCase().split('.');
  if (parts.length <= 2) return hostname.toLowerCase();
  const lastTwo = parts.slice(-2).join('.');
  if (['co.in', 'gov.in', 'org.in', 'co.uk', 'com.au'].includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function inspectUrl(rawUrl) {
  const issues = [];
  let riskPoints = 0;
  let hostname = '';
  let pathname = '';
  let protocol = rawUrl.toLowerCase().startsWith('https://') ? 'https' : 'http';
  let tld = '';
  let isAllowlisted = false;

  try {
    const parsed = new URL(normalizeUrl(rawUrl));
    hostname = parsed.hostname.toLowerCase();
    pathname = parsed.pathname.toLowerCase();
    tld = hostname.split('.').pop() || '';

    if (parsed.username || parsed.password || rawUrl.includes('@')) {
      issues.push('Contains "@" credential-obfuscation syntax');
      riskPoints += 25;
    }
  } catch {
    issues.push('Malformed or obfuscated URL structure');
    return {
      raw: rawUrl,
      domain: rawUrl,
      protocol,
      tld: '',
      pathname: '/',
      isHttps: protocol === 'https',
      isAllowlisted: false,
      issues,
      riskPoints: 18,
    };
  }

  const rootDomain = getRootDomain(hostname);
  isAllowlisted = OFFICIAL_DOMAIN_ALLOWLIST.has(rootDomain);

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    issues.push('Uses raw IP address instead of a domain name');
    riskPoints += 28;
  }

  if (hostname.includes('xn--')) {
    issues.push('Uses Punycode (xn--) which can disguise lookalike characters');
    riskPoints += 26;
  }

  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(rootDomain)) {
    issues.push('Uses a URL shortener that hides the true destination');
    riskPoints += 18;
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    issues.push(`Uses high-risk / frequently abused TLD (.${tld})`);
    riskPoints += 20;
  }

  const dotCount = (hostname.match(/\./g) || []).length;
  if (dotCount >= 3 && !isAllowlisted) {
    issues.push('Excessive subdomains often used to mimic trusted sites');
    riskPoints += 14;
  }

  if (!isAllowlisted) {
    for (const brand of IMPERSONATED_BRANDS) {
      if (hostname.includes(brand)) {
        issues.push(`References "${brand}" on an unofficial domain (${rootDomain})`);
        riskPoints += 24;
        break;
      }
    }
    for (const pattern of LEETSPEAK_BRAND_PATTERNS) {
      if (pattern.regex.test(hostname)) {
        issues.push(`${pattern.label} detected in domain`);
        riskPoints += 25;
        break;
      }
    }
  }

  if (/\.(apk|exe|bat|scr|msi|dmg)(\?|$)/i.test(pathname)) {
    issues.push('Direct downloadable application (.apk/.exe) link');
    riskPoints += 30;
  }

  if (rawUrl.toLowerCase().startsWith('http://') && /(login|verify|kyc|bank|update|secure|signin|otp)/i.test(pathname + hostname)) {
    issues.push('Unencrypted HTTP link requesting sensitive verification');
    riskPoints += 16;
  }

  return {
    raw: rawUrl,
    domain: hostname,
    protocol,
    tld,
    pathname: pathname || '/',
    isHttps: protocol === 'https',
    isAllowlisted,
    issues,
    riskPoints: Math.min(riskPoints, 65),
  };
}

export function analyzeInput(rawText) {
  const text = (rawText || '').trim();
  if (!text) {
    return {
      score: 0,
      riskLevel: 'Low',
      primaryThreat: 'No Input',
      verdict: 'Paste a suspicious message, URL, or app prompt above to analyze its risk.',
      breakdown: { phishing: 0, deceptiveUrls: 0, digitalArrest: 0, maliciousApps: 0 },
      findings: [],
      urls: [],
      recommendations: [],
      matchedTerms: [],
    };
  }

  const findings = [];
  const categoryPoints = {
    phishing: 0,
    deceptiveUrls: 0,
    digitalArrest: 0,
    maliciousApps: 0,
  };
  const matchedTermsSet = new Set();

  for (const rule of RULES) {
    const matches = [...text.matchAll(rule.regex)];
    if (matches.length > 0) {
      const uniqueMatches = [...new Set(matches.map((m) => m[0].trim()))];
      uniqueMatches.forEach((m) => matchedTermsSet.add(m));

      const pts = Math.min(rule.points + (uniqueMatches.length - 1) * 4, rule.points + 10);
      categoryPoints[rule.category] += pts;

      findings.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        label: rule.label,
        match: uniqueMatches.slice(0, 3).join(', '),
        explanation: rule.explanation,
        points: pts,
      });
    }
  }

  const rawUrls = [...new Set((text.match(URL_REGEX) || []).map((u) => u.replace(/[.,;!?)]+$/, '')))];
  const urls = rawUrls.map(inspectUrl);

  for (const u of urls) {
    if (u.issues.length > 0) {
      matchedTermsSet.add(u.raw);
      categoryPoints.deceptiveUrls += u.riskPoints;
      findings.push({
        id: `url-${u.domain}`,
        category: 'deceptiveUrls',
        severity: u.riskPoints >= 25 ? 'critical' : u.riskPoints >= 15 ? 'high' : 'medium',
        label: `Suspicious URL: ${u.domain}`,
        match: u.raw,
        explanation: u.issues.join(' • '),
        points: u.riskPoints,
      });
    }
  }

  const totalRaw =
    categoryPoints.phishing +
    categoryPoints.deceptiveUrls +
    categoryPoints.digitalArrest +
    categoryPoints.maliciousApps;

  const score = Math.min(100, Math.round(100 * (1 - Math.exp(-totalRaw / 58))));

  const breakdown = {
    phishing: Math.min(100, Math.round((categoryPoints.phishing / 55) * 100)),
    deceptiveUrls: Math.min(100, Math.round((categoryPoints.deceptiveUrls / 55) * 100)),
    digitalArrest: Math.min(100, Math.round((categoryPoints.digitalArrest / 55) * 100)),
    maliciousApps: Math.min(100, Math.round((categoryPoints.maliciousApps / 55) * 100)),
  };

  let riskLevel = 'Low';
  if (score >= 75) riskLevel = 'Critical';
  else if (score >= 50) riskLevel = 'High';
  else if (score >= 22) riskLevel = 'Medium';

  let primaryThreat = 'Safe / Low Risk';
  if (score >= 22) {
    const ranked = [
      { name: 'Digital Arrest Scam', pts: categoryPoints.digitalArrest },
      { name: 'Malicious Application', pts: categoryPoints.maliciousApps },
      { name: 'Phishing', pts: categoryPoints.phishing + categoryPoints.deceptiveUrls * 0.7 },
    ].sort((a, b) => b.pts - a.pts);

    if (ranked[0].pts > 0) {
      primaryThreat = ranked[0].name;
    }
  }

  let verdict = '';
  if (riskLevel === 'Critical') {
    verdict = `Strong indicators of a ${primaryThreat}. Do not click links, share codes, install apps, or transfer money.`;
  } else if (riskLevel === 'High') {
    verdict = `High likelihood of a ${primaryThreat}. Verify independently through official channels before taking any action.`;
  } else if (riskLevel === 'Medium') {
    verdict = `Some suspicious patterns detected. Treat with caution and confirm the sender's identity.`;
  } else {
    verdict = 'No major phishing, digital arrest, or malicious app indicators detected. Still stay vigilant with unexpected requests.';
  }

  const recommendations = [];
  if (categoryPoints.digitalArrest > 0) {
    recommendations.push('Hang up or block immediately — police, CBI, NCB, and courts NEVER conduct "digital arrests" or video interrogations.');
    recommendations.push('Never transfer money to any "RBI verification" or "escrow" account.');
  }
  if (categoryPoints.maliciousApps > 0) {
    recommendations.push('Never install .apk files shared over SMS, WhatsApp, or Telegram, and never install AnyDesk/TeamViewer for strangers.');
    recommendations.push('If already installed, turn off mobile data/Wi-Fi, uninstall the app, and change banking passwords from a clean device.');
  }
  if (categoryPoints.phishing > 0 || categoryPoints.deceptiveUrls > 0) {
    recommendations.push('Do not click the embedded link. Open your bank or service provider’s official app or type their known website manually.');
    recommendations.push('Never share OTPs, CVVs, PINs, or passwords with anyone claiming to be customer support.');
  }
  if (score >= 22) {
    recommendations.push('Report cybercrime incidents in India at cybercrime.gov.in or call the national helpline 1930.');
  } else {
    recommendations.push('Even when a message looks clean, verify unexpected payment or login requests via a trusted phone number.');
  }

  return {
    score,
    riskLevel,
    primaryThreat,
    verdict,
    breakdown,
    findings: findings.sort((a, b) => b.points - a.points),
    urls,
    recommendations,
    matchedTerms: [...matchedTermsSet],
  };
}

export const SAMPLE_INPUTS = [
  {
    id: 'phishing',
    label: 'Phishing SMS',
    text: 'URGENT: Your SBI KYC is expired! Your account will be blocked within 2 hours. Click here to verify PAN & OTP immediately: http://sbi-kyc-update.xyz/login',
  },
  {
    id: 'digital-arrest',
    label: 'Digital Arrest Scam',
    text: 'This is Mumbai Police Cyber Crime Cell. A FedEx parcel in your Aadhaar name was seized with illegal drugs. You are under Digital Arrest. Join Skype video interrogation now, do not disconnect or tell anyone, and transfer funds to RBI verification account to prove innocence.',
  },
  {
    id: 'malicious-app',
    label: 'Malicious APK',
    text: 'Install our official customer support update via https://bit.ly/bank-support.apk and allow Accessibility Service permission. Also download AnyDesk QuickSupport and share your 9-digit code to receive your refund.',
  },
  {
    id: 'upi-trap',
    label: 'UPI / Electricity Scam',
    text: 'Dear customer, your electricity power will be disconnected tonight at 9:30 PM because previous month bill not update. Call our officer at +91 9876543210 or enter your UPI PIN to receive your ₹499 cashback reward.',
  },
  {
    id: 'safe',
    label: 'Safe Message',
    text: 'Hi team, the security awareness workshop is scheduled for Friday at 3:00 PM in Conference Room B. You can review the agenda on https://cybercrime.gov.in before we meet.',
  },
];

export const THREAT_GUIDES = [
  {
    id: 'phishing',
    title: 'Phishing & Deceptive URLs',
    badge: 'Credential Theft',
    summary: 'Fraudulent SMS, emails, or WhatsApp messages pretending to be banks, delivery services, or utilities to steal OTPs, UPI PINs, or card details.',
    redFlags: [
      'Artificial urgency ("account blocked in 2 hours", "power disconnected tonight").',
      'Lookalike domains (e.g. sbi-kyc-update.xyz, paypa1.com) or URL shorteners.',
      'Requests to enter a UPI PIN or scan a QR code just to "receive" money.',
    ],
    action: 'Never click links in urgent messages. Open the official app directly or call the number on the back of your bank card.',
  },
  {
    id: 'digital-arrest',
    title: 'Digital Arrest Scams',
    badge: 'Psychological Coercion',
    summary: 'Scammers impersonate CBI, Police, NCB, Customs, or TRAI officers, claiming your Aadhaar or a seized parcel is linked to a crime, and force you onto a video call.',
    redFlags: [
      'Claims of a seized FedEx/DHL parcel with drugs or fake passports.',
      'Demands to stay on Skype/WhatsApp video ("do not disconnect or tell family").',
      'Pressure to transfer money to an "RBI verification" or "safe escrow" account.',
    ],
    action: 'Law enforcement NEVER conducts arrests or interrogations on video calls. Disconnect immediately and call 1930.',
  },
  {
    id: 'malicious-apps',
    title: 'Malicious Applications',
    badge: 'Device Takeover',
    summary: 'Fake banking, KYC, or loan apps distributed as .apk files—or legitimate remote-access tools like AnyDesk—used to read SMS OTPs and control your phone.',
    redFlags: [
      'Links ending in .apk or instructions to "enable unknown sources".',
      'Requests to install AnyDesk, TeamViewer, or QuickSupport for a refund/KYC.',
      'Prompts asking for Accessibility Service, SMS read, or Device Admin permissions.',
    ],
    action: 'Only install apps from Google Play Store / Apple App Store. Never share screen-sharing codes with strangers.',
  },
];

export const QUIZ_SCENARIOS = [
  {
    id: 'q1',
    prompt: 'You receive an SMS: "Dear Consumer, your electricity power will be disconnected tonight at 9:30 PM as your previous month bill was not updated. Call our officer at +91-98112XXXXX immediately."',
    options: ['Safe', 'Phishing Scam', 'Digital Arrest Scam', 'Malicious Application'],
    correct: 'Phishing Scam',
    explanation: 'Utility companies do not send same-night disconnection threats from personal mobile numbers. This is a classic urgency phishing tactic.',
  },
  {
    id: 'q2',
    prompt: 'A caller claiming to be from "Narcotics Control Bureau" says a FedEx parcel using your Aadhaar had illegal drugs, and tells you to stay on a Skype video call without telling your family until you transfer ₹50,000 to an "RBI verification account".',
    options: ['Safe', 'Phishing Scam', 'Digital Arrest Scam', 'Malicious Application'],
    correct: 'Digital Arrest Scam',
    explanation: 'Police, CBI, and NCB never conduct video interrogations ("digital arrest") or ask for money to verify innocence.',
  },
  {
    id: 'q3',
    prompt: 'A "bank executive" on WhatsApp sends you `SBI-KYC-Update.apk` and asks you to allow "Install from unknown sources" and enable Accessibility Service so your KYC completes automatically.',
    options: ['Safe', 'Phishing Scam', 'Digital Arrest Scam', 'Malicious Application'],
    correct: 'Malicious Application',
    explanation: 'Installing .apk files outside the Play Store and granting Accessibility permissions lets malware read your OTPs and take over your phone.',
  },
  {
    id: 'q4',
    prompt: 'A buyer on an online marketplace sends a QR code and says: "Scan this and enter your UPI PIN to receive the ₹4,000 advance payment."',
    options: ['Safe', 'Phishing Scam', 'Digital Arrest Scam', 'Malicious Application'],
    correct: 'Phishing Scam',
    explanation: 'Entering a UPI PIN ALWAYS sends money out of your account—you never enter a PIN to receive funds.',
  },
  {
    id: 'q5',
    prompt: 'Your company IT team sends a calendar invite for a security briefing with a link to `https://cybercrime.gov.in` to read official advisories.',
    options: ['Safe', 'Phishing Scam', 'Digital Arrest Scam', 'Malicious Application'],
    correct: 'Safe',
    explanation: '`cybercrime.gov.in` is the official Indian government cybercrime portal, and there are no urgency threats, OTP requests, or suspicious downloads.',
  },
];
