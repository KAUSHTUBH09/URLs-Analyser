import type {
  RiskLevel,
  SecurityFinding,
  UrlAnalysisResult,
} from '../shared/types.ts';

const DANGEROUS_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'blob:',
]);

const SUSPICIOUS_TLDS = new Set([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'click',
  'work',
  'support',
  'cam',
  'rest',
  'loan',
  'bid',
  'win',
  'men',
  'kim',
  'stream',
  'download',
  'review',
  'country',
  'racing',
  'party',
  'icu',
  'monster',
  'buzz',
  'cyou',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'ow.ly',
  'goo.gl',
  'buff.ly',
  'rebrand.ly',
  'tiny.cc',
  's.id',
  'bl.ink',
]);

const PHISHING_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'log-in',
  'verify',
  'verification',
  'account',
  'secure',
  'security',
  'update',
  'suspend',
  'suspended',
  'locked',
  'password',
  'reset',
  'credential',
  'wallet',
  'confirm',
  'urgent',
  'billing',
  'invoice',
  'refund',
  'claim',
  'banking',
  'webscr',
  'auth',
  'oauth',
  'support-desk',
];

const BRAND_TARGETS: Array<{ brand: string; officialDomains: string[]; lookalikes: RegExp }> = [
  { brand: 'PayPal', officialDomains: ['paypal.com'], lookalikes: /paypa[l1!]|pay-pal|ppal/i },
  { brand: 'Microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'], lookalikes: /micros[o0]ft|m1crosoft|office365|0ffice/i },
  { brand: 'Apple', officialDomains: ['apple.com', 'icloud.com'], lookalikes: /app[l1]e-?id|ic[l1]oud|app1e/i },
  { brand: 'Google', officialDomains: ['google.com', 'gmail.com', 'accounts.google.com'], lookalikes: /g[o0]{2}g[l1]e|gma[i1]l-?verify/i },
  { brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk'], lookalikes: /amaz[o0]n|arnazon/i },
  { brand: 'Netflix', officialDomains: ['netflix.com'], lookalikes: /netf[l1]ix|net-flix/i },
  { brand: 'Meta / Facebook', officialDomains: ['facebook.com', 'meta.com', 'instagram.com'], lookalikes: /faceb[o0]{2}k|rnsta|instagr[a4]m/i },
  { brand: 'GitHub', officialDomains: ['github.com'], lookalikes: /g[i1]thub-?login|gith[u]b-?auth/i },
  { brand: 'Stripe', officialDomains: ['stripe.com'], lookalikes: /str[i1]pe-?verify|stripe-?billing/i },
];

const EXECUTABLE_EXT_RE = /\.(exe|msi|bat|cmd|scr|ps1|vbs|js|jar|apk|dmg|pkg|iso|zip|rar|7z)$/i;

const SENSITIVE_QUERY_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'return',
  'return_url',
  'next',
  'url',
  'goto',
  'dest',
  'destination',
  'password',
  'passwd',
  'pwd',
  'token',
  'access_token',
  'session',
  'ssn',
  'card',
  'cvv',
]);

function isIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

function isPrivateOrLoopbackIpv4(host: string): boolean {
  if (!isIpv4(host)) return false;
  const [a, b] = host.split('.').map(Number);
  return (
    a === 127 ||
    a === 10 ||
    a === 0 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function isIpv6(host: string): boolean {
  return host.startsWith('[') && host.endsWith(']');
}

function getRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

function getOfficialDomainMatch(hostname: string, officialDomains: string[]): boolean {
  return officialDomains.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}

export function validateAndNormalizeUrlInput(rawInput: string): {
  valid: boolean;
  error?: string;
  normalized?: string;
  isDangerousScheme?: boolean;
  scheme?: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a URL to analyze.' };
  }
  if (trimmed.length > 2048) {
    return { valid: false, error: 'URL exceeds the maximum allowed length of 2,048 characters.' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, error: 'URL cannot contain spaces. Remove whitespace and try again.' };
  }

  const lower = trimmed.toLowerCase();
  for (const scheme of DANGEROUS_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return {
        valid: true,
        normalized: trimmed,
        isDangerousScheme: true,
        scheme,
      };
    }
  }

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        error: `Unsupported URL scheme "${parsed.protocol}". Enter an http:// or https:// URL.`,
      };
    }
    if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIpv6(parsed.hostname) && parsed.hostname !== 'localhost')) {
      return { valid: false, error: 'Enter a valid domain name or URL (for example, https://example.com).' };
    }
    return { valid: true, normalized: parsed.toString(), isDangerousScheme: false, scheme: parsed.protocol };
  } catch {
    return { valid: false, error: 'The URL format is invalid. Check for typos and try again.' };
  }
}

function extractWrappedRedirectUrl(parsed: URL): string | null {
  const outer = parsed.toString();
  for (const [, value] of parsed.searchParams.entries()) {
    const trimmed = value.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    const colonIdx = lower.indexOf(':');
    const scheme = colonIdx > 0 ? lower.slice(0, colonIdx + 1) : '';
    const looksLikeUrl =
      lower.startsWith('http://') ||
      lower.startsWith('https://') ||
      DANGEROUS_SCHEMES.has(scheme);

    if (looksLikeUrl && trimmed !== outer) {
      const check = validateAndNormalizeUrlInput(trimmed);
      if (check.valid && check.normalized) {
        return check.normalized;
      }
    }
  }
  return null;
}

export function analyzeUrl(rawInput: string): UrlAnalysisResult {
  return analyzeUrlInternal(rawInput, 0);
}

function analyzeUrlInternal(rawInput: string, depth: number): UrlAnalysisResult {
  const validation = validateAndNormalizeUrlInput(rawInput);
  if (!validation.valid || !validation.normalized) {
    throw new Error(validation.error ?? 'Invalid URL input.');
  }

  // Handle dangerous executable/data schemes immediately without fetching or rendering as links.
  if (validation.isDangerousScheme) {
    const scheme = validation.scheme ?? 'unknown:';
    const findings: SecurityFinding[] = [
      {
        id: 'dangerous-scheme',
        title: 'Executable or embedded URI scheme',
        category: 'Protocol',
        severity: 'critical',
        points: 95,
        detail: `The "${scheme}" scheme can execute code or embed deceptive payloads directly inside a browser instead of navigating to a standard website.`,
      },
    ];
    return {
      url: validation.normalized,
      hostname: scheme.replace(':', ''),
      protocol: scheme,
      riskScore: 95,
      riskLevel: 'Critical',
      summary: 'Critical risk detected: this URI uses a non-web executable or data scheme and should not be opened.',
      findings,
      recommendations: [
        'Do not open, copy into your browser address bar, or share this link.',
        'Verify links only start with https:// before visiting them.',
        'Report the message containing this link if it arrived unexpectedly.',
      ],
      checksPassed: 0,
      checksTotal: 1,
      parsed: {
        normalizedUrl: validation.normalized,
        protocol: scheme,
        hostname: '(none)',
        subdomainCount: 0,
        port: '(default)',
        pathname: '',
        queryParamCount: 0,
        hasFragment: false,
      },
    };
  }

  const parsed = new URL(validation.normalized);
  const hostname = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol;
  const pathname = parsed.pathname || '/';
  const rawSearch = parsed.search || '';
  const queryParams = Array.from(parsed.searchParams.keys());
  const labels = hostname.split('.').filter(Boolean);
  const tld = !isIpv4(hostname) && !isIpv6(hostname) && labels.length > 1 ? labels[labels.length - 1] : '';
  const subdomainCount = !isIpv4(hostname) && !isIpv6(hostname) && labels.length > 2 ? labels.length - 2 : 0;

  const findings: SecurityFinding[] = [];
  const recommendations = new Set<string>();
  let totalPoints = 0;

  const recordFinding = (finding: SecurityFinding, recommendation?: string) => {
    findings.push(finding);
    totalPoints += finding.points;
    if (recommendation) recommendations.add(recommendation);
  };

  // 1. Transport protocol (HTTPS vs HTTP)
  if (protocol === 'http:') {
    recordFinding(
      {
        id: 'insecure-http',
        title: 'Unencrypted HTTP connection',
        category: 'Protocol',
        severity: 'medium',
        points: 20,
        detail: 'This URL uses plain HTTP instead of HTTPS. Data sent over HTTP can be intercepted or tampered with on untrusted networks.',
      },
      'Avoid entering passwords or payment information on HTTP websites; look for an HTTPS version.'
    );
  } else {
    recordFinding({
      id: 'https-enabled',
      title: 'Uses HTTPS transport',
      category: 'Protocol',
      severity: 'pass',
      points: 0,
      detail: 'The URL specifies HTTPS encryption for data in transit (note: HTTPS alone does not prove a site is trustworthy).',
    });
  }

  // 2. Embedded credentials / @ authority spoofing
  // WHATWG URL puts authority-section userinfo into username/password without flagging /@handle paths.
  if (parsed.username || parsed.password) {
    recordFinding(
      {
        id: 'embedded-credentials',
        title: 'Embedded "@" authority or credentials',
        category: 'Obfuscation',
        severity: 'high',
        points: 35,
        detail: 'The URL contains an "@" symbol before or inside the authority section, a classic trick to disguise the true destination host.',
      },
      'Ignore everything before the "@" symbol and never trust links that embed credentials inside the URL.'
    );
  } else {
    recordFinding({
      id: 'no-credentials',
      title: 'No embedded URL credentials',
      category: 'Obfuscation',
      severity: 'pass',
      points: 0,
      detail: 'No username, password, or "@" host-spoofing syntax was detected.',
    });
  }

  // 3. Raw IP address host / loopback / private network
  if (isIpv4(hostname) || isIpv6(hostname) || hostname === 'localhost') {
    const isPrivate = isPrivateOrLoopbackIpv4(hostname) || hostname === 'localhost';
    recordFinding(
      {
        id: 'ip-address-host',
        title: isPrivate ? 'Private or local network address' : 'Raw IP address used instead of domain',
        category: 'Host',
        severity: 'high',
        points: isPrivate ? 30 : 28,
        detail: isPrivate
          ? 'The host targets a loopback or private network address (e.g., localhost or RFC 1918 range), which should never appear in public links.'
          : 'Legitimate public websites almost always use a registered domain name. Links pointing directly to an IP address are frequently used in phishing and malware delivery.',
      },
      'Do not visit links pointing directly to raw IP addresses or internal network ranges unless you expect a local developer service.'
    );
  } else {
    recordFinding({
      id: 'domain-host',
      title: 'Uses standard domain name',
      category: 'Host',
      severity: 'pass',
      points: 0,
      detail: 'The URL resolves to a named domain rather than a raw IP address.',
    });
  }

  // 4. Punycode / IDN homograph check
  const hasPunycode = hostname.includes('xn--');
  const hasNonAscii = /[^\x00-\x7F]/.test(rawInput);
  if (hasPunycode || hasNonAscii) {
    recordFinding(
      {
        id: 'punycode-homograph',
        title: 'Internationalized / Punycode domain characters',
        category: 'Spoofing',
        severity: 'high',
        points: 26,
        detail: 'Punycode ("xn--") or non-ASCII characters in a hostname can be used in homograph attacks to visually imitate trusted brands.',
      },
      'Inspect the exact character encoding of the domain carefully before signing in or sharing data.'
    );
  } else {
    recordFinding({
      id: 'ascii-domain',
      title: 'Clean ASCII domain characters',
      category: 'Spoofing',
      severity: 'pass',
      points: 0,
      detail: 'No punycode prefixes or visually confusable non-ASCII characters were detected in the hostname.',
    });
  }

  // 5. Subdomain nesting depth
  if (subdomainCount >= 3) {
    recordFinding(
      {
        id: 'excessive-subdomains',
        title: 'Deeply nested subdomain chain',
        category: 'Structure',
        severity: 'medium',
        points: 18,
        detail: `Detected ${subdomainCount} subdomain levels before the primary domain. Attackers often prepend trusted names as subdomains to fool users.`,
      },
      'Read the domain from right to left—the last two segments before the first "/" identify the real website owner.'
    );
  } else {
    recordFinding({
      id: 'clean-subdomains',
      title: 'Normal subdomain depth',
      category: 'Structure',
      severity: 'pass',
      points: 0,
      detail: `Hostname uses ${subdomainCount} subdomain level${subdomainCount === 1 ? '' : 's'}, within standard limits.`,
    });
  }

  // 6. Top-level domain reputation check
  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    recordFinding(
      {
        id: 'suspicious-tld',
        title: `Higher-risk top-level domain (.${tld})`,
        category: 'Reputation',
        severity: 'medium',
        points: 18,
        detail: `Domains ending in ".${tld}" are frequently associated with disposable phishing pages or deceptive file downloads.`,
      },
      `Double-check whether the organization genuinely operates on a ".${tld}" domain before interacting with it.`
    );
  } else {
    recordFinding({
      id: 'standard-tld',
      title: 'Standard top-level domain',
      category: 'Reputation',
      severity: 'pass',
      points: 0,
      detail: tld ? `The ".${tld}" TLD is not on the high-abuse TLD list.` : 'No high-abuse TLD detected.',
    });
  }

  // 7. URL Shortener detection
  const bareHost = hostname.replace(/^www\./, '');
  if (URL_SHORTENERS.has(bareHost)) {
    recordFinding(
      {
        id: 'url-shortener',
        title: 'Shortened URL conceals final destination',
        category: 'Obfuscation',
        severity: 'medium',
        points: 18,
        detail: `"${bareHost}" redirects visitors to another address, hiding the real target domain until after you click.`,
      },
      'Use a link-expansion preview service or confirm with the sender before opening shortened URLs.'
    );
  } else {
    recordFinding({
      id: 'not-shortened',
      title: 'Destination domain is visible',
      category: 'Obfuscation',
      severity: 'pass',
      points: 0,
      detail: 'This URL does not use a known public URL shortener.',
    });
  }

  // 8. Brand impersonation / typosquat check
  const matchedBrand = BRAND_TARGETS.find(
    (item) => item.lookalikes.test(hostname) && !getOfficialDomainMatch(hostname, item.officialDomains)
  );
  if (matchedBrand) {
    recordFinding(
      {
        id: 'brand-impersonation',
        title: `Possible ${matchedBrand.brand} lookalike domain`,
        category: 'Phishing',
        severity: 'critical',
        points: 38,
        detail: `The hostname resembles ${matchedBrand.brand} (${matchedBrand.officialDomains[0]}) but is not an official domain for that brand.`,
      },
      `Navigate directly to ${matchedBrand.officialDomains[0]} by typing it into your browser instead of using this link.`
    );
  } else {
    recordFinding({
      id: 'no-brand-spoof',
      title: 'No obvious brand typosquatting',
      category: 'Phishing',
      severity: 'pass',
      points: 0,
      detail: 'Hostname did not match common lookalike patterns for major impersonated brands.',
    });
  }

  // 9. Phishing keyword density across hostname + path (token-boundary match avoids "author" matching "auth")
  const combinedInspect = `${hostname}${pathname}`.toLowerCase();
  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => {
    const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(?:^|[^a-z0-9])${escaped}(?:$|[^a-z0-9])`, 'i').test(combinedInspect);
  });
  if (matchedKeywords.length >= 2) {
    const severe = matchedKeywords.length >= 3;
    recordFinding(
      {
        id: 'phishing-keywords',
        title: 'Multiple account-action keywords in URL',
        category: 'Phishing',
        severity: severe ? 'high' : 'medium',
        points: severe ? 22 : 14,
        detail: `Found sensitive action terms (${matchedKeywords.slice(0, 5).join(', ')}) combined in the domain or path, common in credential-harvesting links.`,
      },
      'Verify urgent account or verification requests directly through the service’s official app or bookmarked website.'
    );
  } else {
    recordFinding({
      id: 'clean-keywords',
      title: 'No suspicious keyword clustering',
      category: 'Phishing',
      severity: 'pass',
      points: 0,
      detail: 'No cluster of urgency or credential-harvesting keywords was found in the URL path or host.',
    });
  }

  // 10. Domain hyphenation / digit obfuscation & length
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  const urlLength = parsed.toString().length;
  if (hyphenCount >= 3 || urlLength > 140) {
    recordFinding(
      {
        id: 'url-complexity',
        title: urlLength > 140 ? 'Unusually long or padded URL' : 'Excessive hyphens in domain name',
        category: 'Structure',
        severity: 'low',
        points: urlLength > 140 && hyphenCount >= 3 ? 16 : 10,
        detail: `URL length is ${urlLength} characters with ${hyphenCount} hyphen${hyphenCount === 1 ? '' : 's'} in the hostname. Long or hyphen-heavy links are often used to obscure the true target.`,
      },
      'Be cautious with overly long or heavily hyphenated links, especially inside emails or SMS messages.'
    );
  } else {
    recordFinding({
      id: 'normal-length',
      title: 'Normal URL length and structure',
      category: 'Structure',
      severity: 'pass',
      points: 0,
      detail: `URL length is ${urlLength} characters with ${hyphenCount} hyphen${hyphenCount === 1 ? '' : 's'} in the hostname.`,
    });
  }

  // 11. Non-standard port check
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    recordFinding(
      {
        id: 'non-standard-port',
        title: `Non-standard port (:${parsed.port})`,
        category: 'Structure',
        severity: 'low',
        points: 12,
        detail: `Standard web services operate on port 80 or 443. Explicit port ":${parsed.port}" may indicate a temporary host, staging endpoint, or untrusted server.`,
      },
      'Confirm why this link specifies a custom network port before submitting any sensitive information.'
    );
  } else {
    recordFinding({
      id: 'standard-port',
      title: 'Uses standard web port',
      category: 'Structure',
      severity: 'pass',
      points: 0,
      detail: 'No unusual TCP port is declared in the URL.',
    });
  }

  // 12. Executable file download or sensitive/redirect query parameters
  const suspiciousParams = queryParams.filter((key) => SENSITIVE_QUERY_KEYS.has(key.toLowerCase()));
  const hasExecutableExt = EXECUTABLE_EXT_RE.test(pathname);
  if (hasExecutableExt) {
    recordFinding(
      {
        id: 'executable-download',
        title: 'Direct executable or archive file path',
        category: 'Payload',
        severity: 'high',
        points: 25,
        detail: `The path ends with a potentially executable or archived file extension (${pathname.split('/').pop() ?? ''}).`,
      },
      'Never run executables or archives downloaded from unverified links; scan files with up-to-date antivirus software.'
    );
  } else if (suspiciousParams.length > 0 || rawSearch.toLowerCase().includes('http://') || rawSearch.toLowerCase().includes('https://')) {
    recordFinding(
      {
        id: 'redirect-or-sensitive-params',
        title: 'Redirect or sensitive query parameters',
        category: 'Query',
        severity: 'low',
        points: 10,
        detail:
          suspiciousParams.length > 0
            ? `Query string includes redirect or sensitive keys (${suspiciousParams.slice(0, 4).join(', ')}). Open redirects can bounce users to malicious sites.`
            : 'Query string contains an embedded URL, which can be used in open-redirect phishing flows.',
      },
      'Check where redirect query parameters lead before signing in or approving OAuth prompts.'
    );
  } else {
    recordFinding({
      id: 'clean-path-query',
      title: 'No risky downloads or redirect parameters',
      category: 'Payload',
      severity: 'pass',
      points: 0,
      detail: 'Path does not target executable file types and contains no flagged redirect or credential query keys.',
    });
  }

  // 13. Unwrap & inspect embedded redirect wrapper destinations (e.g. Google /url?q=...)
  let wrappedTargetHost: string | null = null;
  if (depth < 2) {
    const wrappedTarget = extractWrappedRedirectUrl(parsed);
    if (wrappedTarget) {
      const targetResult = analyzeUrlInternal(wrappedTarget, depth + 1);
      wrappedTargetHost = targetResult.hostname;
      const targetFlagged = targetResult.findings.filter((f) => f.severity !== 'pass');

      // Remove the generic pass row from check #12 if it was emitted
      const cleanIdx = findings.findIndex((f) => f.id === 'clean-path-query');
      if (cleanIdx !== -1) {
        findings.splice(cleanIdx, 1);
      }

      if (targetFlagged.length > 0) {
        // Ensure the wrapper warning itself is clearly recorded
        const hasRedirectRow = findings.some((f) => f.id === 'redirect-or-sensitive-params');
        if (!hasRedirectRow) {
          recordFinding(
            {
              id: 'redirect-wrapper',
              title: 'Redirect wrapper hides destination',
              category: 'Redirect',
              severity: 'medium',
              points: 12,
              detail: `This link on "${hostname}" forwards visitors to "${targetResult.hostname}". Wrapped redirects are commonly used to bypass trust checks.`,
            },
            `Inspect the final destination ("${targetResult.hostname}") directly instead of relying on the outer redirect host.`
          );
        }

        for (const tf of targetFlagged) {
          recordFinding({
            id: `wrapped-${tf.id}`,
            title: `Target: ${tf.title}`,
            category: tf.category,
            severity: tf.severity,
            points: tf.points,
            detail: `Inside wrapped destination "${targetResult.hostname}": ${tf.detail}`,
          });
        }
        for (const rec of targetResult.recommendations) {
          recommendations.add(rec);
        }
      } else if (!findings.some((f) => f.id === 'redirect-or-sensitive-params')) {
        recordFinding({
          id: 'redirect-wrapper-clean',
          title: `Redirects to ${targetResult.hostname}`,
          category: 'Redirect',
          severity: 'low',
          points: 5,
          detail: `This URL wraps a redirect to "${targetResult.hostname}". Static inspection of the destination found no structural red flags.`,
        });
      }
    }
  }

  // Sort findings so flagged issues appear first by severity, then passed checks.
  const severityOrder: Record<SecurityFinding['severity'], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    pass: 4,
  };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const riskScore = Math.min(100, Math.max(0, totalPoints));
  const riskLevel = getRiskLevel(riskScore);
  const checksTotal = findings.length;
  const checksPassed = findings.filter((f) => f.severity === 'pass').length;
  const flaggedCount = checksTotal - checksPassed;

  if (recommendations.size === 0) {
    recommendations.add('No major structural red flags were detected; still verify the sender before entering sensitive credentials.');
    recommendations.add('Keep your browser and password manager updated—password managers refuse to autofill on mismatched domains.');
  }

  let summary = '';
  if (riskLevel === 'Low') {
    summary =
      flaggedCount === 0
        ? 'All structural security checks passed. No suspicious URL patterns were identified.'
        : `Low risk overall with ${flaggedCount} minor observation${flaggedCount === 1 ? '' : 's'} to review before visiting.`;
  } else if (riskLevel === 'Medium') {
    summary = wrappedTargetHost
      ? `Moderate risk: redirect on ${hostname} points to ${wrappedTargetHost} with ${flaggedCount} pattern${flaggedCount === 1 ? '' : 's'} to review.`
      : `Moderate risk: ${flaggedCount} suspicious pattern${flaggedCount === 1 ? '' : 's'} detected. Exercise caution and confirm the destination before interacting.`;
  } else if (riskLevel === 'High') {
    summary = wrappedTargetHost
      ? `High risk: redirect on ${hostname} conceals a suspicious destination (${wrappedTargetHost}). Do not enter passwords or download files.`
      : `High risk: ${flaggedCount} security warning${flaggedCount === 1 ? '' : 's'} detected. Do not enter passwords or download files from this link.`;
  } else {
    summary = wrappedTargetHost
      ? `Critical risk: redirect on ${hostname} conceals a high-risk destination (${wrappedTargetHost}). Avoid opening this link.`
      : `Critical risk: strong phishing or malicious URL indicators detected (${flaggedCount} warning${flaggedCount === 1 ? '' : 's'}). Avoid opening this link.`;
  }

  return {
    url: parsed.toString(),
    hostname,
    protocol,
    riskScore,
    riskLevel,
    summary,
    findings,
    recommendations: Array.from(recommendations),
    checksPassed,
    checksTotal,
    parsed: {
      normalizedUrl: parsed.toString(),
      protocol,
      hostname,
      subdomainCount,
      port: parsed.port || (protocol === 'https:' ? '443 (default)' : '80 (default)'),
      pathname,
      queryParamCount: queryParams.length,
      hasFragment: Boolean(parsed.hash),
    },
  };
}
