import type { FindingSeverity, ParsedUrlParts, RiskLevel } from '../../shared/types';

export function formatScanTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function getRiskTextClass(level: RiskLevel): string {
  switch (level) {
    case 'Critical':
      return 'text-red-700';
    case 'High':
      return 'text-orange-700';
    case 'Medium':
      return 'text-amber-700';
    case 'Low':
    default:
      return 'text-emerald-700';
  }
}

export function getRiskStrokeColor(level: RiskLevel): string {
  switch (level) {
    case 'Critical':
      return '#b91c1c';
    case 'High':
      return '#c2410c';
    case 'Medium':
      return '#b45309';
    case 'Low':
    default:
      return '#15803d';
  }
}

export function getRiskLabel(level: RiskLevel): string {
  return `${level} Risk`;
}

export function getSeverityMeta(severity: FindingSeverity): {
  label: string;
  textClass: string;
} {
  switch (severity) {
    case 'critical':
      return { label: 'Critical', textClass: 'text-red-700' };
    case 'high':
      return { label: 'High', textClass: 'text-orange-700' };
    case 'medium':
      return { label: 'Medium', textClass: 'text-amber-700' };
    case 'low':
      return { label: 'Low', textClass: 'text-slate-700' };
    case 'pass':
    default:
      return { label: 'Pass', textClass: 'text-emerald-700' };
  }
}

export function parseSafeDisplayParts(rawUrl: string, fallbackProtocol: string, fallbackHost: string): ParsedUrlParts {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        normalizedUrl: rawUrl,
        protocol: parsed.protocol,
        hostname: '(none)',
        subdomainCount: 0,
        port: '(none)',
        pathname: '',
        queryParamCount: 0,
        hasFragment: false,
      };
    }
    const labels = parsed.hostname.split('.').filter(Boolean);
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) || parsed.hostname.startsWith('[');
    const subdomainCount = !isIp && labels.length > 2 ? labels.length - 2 : 0;
    return {
      normalizedUrl: parsed.toString(),
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      subdomainCount,
      port: parsed.port || (parsed.protocol === 'https:' ? '443 (default)' : '80 (default)'),
      pathname: parsed.pathname || '/',
      queryParamCount: Array.from(parsed.searchParams.keys()).length,
      hasFragment: Boolean(parsed.hash),
    };
  } catch {
    return {
      normalizedUrl: rawUrl,
      protocol: fallbackProtocol,
      hostname: fallbackHost,
      subdomainCount: 0,
      port: '(default)',
      pathname: '/',
      queryParamCount: 0,
      hasFragment: false,
    };
  }
}
