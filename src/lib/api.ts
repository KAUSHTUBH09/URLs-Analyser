import type {
  AppConfigResponse,
  AuthSessionResponse,
  HistoryStats,
  RiskLevel,
  UrlAnalysisRecord,
  UserProfile,
} from '../../shared/types';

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

  const response = await fetch(path, {
    ...options,
    headers,
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message =
      typeof data?.error === 'string'
        ? data.error
        : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return data as T;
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
