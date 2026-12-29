import type {
  AppConfigResponse,
  AuthSessionResponse,
  HistoryStats,
  RiskLevel,
  UrlAnalysisRecord,
  UserProfile,
} from '../../shared/types';

const TRANSIENT_STATUSES = new Set([502, 503, 504]);

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  token?: string
): Promise<T> {
  const headers = new Headers(options.headers);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const maxAttempts = options.method === 'DELETE' || options.method === 'POST' ? 1 : 3;
  let lastError: Error | null = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const response = await fetch(path, {
        ...options,
        headers,
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        if (TRANSIENT_STATUSES.has(response.status) && attempt < maxAttempts) {
          await delay(700 * attempt);
          continue;
        }
        const message =
          TRANSIENT_STATUSES.has(response.status)
            ? 'The server is waking up from sleep. Please wait a few seconds and try again.'
            : typeof data?.error === 'string'
              ? data.error
              : `Request failed (${response.status})`;
        throw new Error(message);
      }
      return data as T;
    } catch (err) {
      if (err instanceof TypeError && attempt < maxAttempts) {
        lastError = new Error('The server is waking up or unreachable. Retrying…');
        await delay(700 * attempt);
        continue;
      }
      if (err instanceof TypeError) {
        throw new Error(
          'Unable to reach the server right now (it may be waking up). Wait a moment and try again.'
        );
      }
      throw err instanceof Error ? err : lastError ?? new Error('Request failed.');
    }
  }

  throw lastError ?? new Error('Unable to reach the server.');
}

export function fetchAppConfig(): Promise<AppConfigResponse> {
  return requestJson<AppConfigResponse>('/api/config');
}

export function registerAccount(payload: {
  fullName: string;
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function loginAccount(payload: {
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function logoutAccount(token: string): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>(
    '/api/auth/logout',
    { method: 'POST' },
    token
  );
}

export function fetchCurrentUser(token: string): Promise<{ user: UserProfile }> {
  return requestJson<{ user: UserProfile }>('/api/auth/me', {}, token);
}

export function analyzeUrlRequest(
  token: string,
  url: string
): Promise<{ analysis: UrlAnalysisRecord }> {
  return requestJson<{ analysis: UrlAnalysisRecord }>(
    '/api/analyze',
    {
      method: 'POST',
      body: JSON.stringify({ url }),
    },
    token
  );
}

export function fetchHistory(
  token: string,
  filters: { search?: string; riskLevel?: RiskLevel | 'All' } = {}
): Promise<{ records: UrlAnalysisRecord[]; stats: HistoryStats }> {
  const params = new URLSearchParams();
  if (filters.search?.trim()) params.set('search', filters.search.trim());
  if (filters.riskLevel && filters.riskLevel !== 'All') {
    params.set('riskLevel', filters.riskLevel);
  }
  const qs = params.toString();
  return requestJson<{ records: UrlAnalysisRecord[]; stats: HistoryStats }>(
    `/api/history${qs ? `?${qs}` : ''}`,
    {},
    token
  );
}

export function deleteHistoryRecord(
  token: string,
  id: string
): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>(
    `/api/history/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
    token
  );
}
