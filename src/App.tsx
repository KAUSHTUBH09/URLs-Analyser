import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  ArrowRight,
  Database,
  History,
  Loader2,
  LogOut,
  Menu,
  Shield,
  X,
} from 'lucide-react';
import type {
  AuthSessionResponse,
  HistoryStats,
  RiskLevel,
  UrlAnalysisRecord,
  UserProfile,
} from '../shared/types';
import {
  analyzeUrlRequest,
  deleteHistoryRecord,
  fetchAppConfig,
  fetchHistory,
  logoutAccount,
} from './lib/api';
import { formatScanTimestamp, getRiskTextClass } from './lib/format';
import { AnalysisReport } from './components/AnalysisReport';
import { AuthScreen } from './components/AuthScreen';
import { HistoryView } from './components/HistoryView';
import { SetupGuideView } from './components/SetupGuideView';

type DashboardView = 'analyzer' | 'history' | 'setup';

const SAMPLE_URLS = [
  { label: 'Clean HTTPS', url: 'https://developer.mozilla.org/en-US/docs/Web/Security' },
  { label: 'Shortened HTTP', url: 'http://bit.ly/update-account?redirect=https://example.org' },
  { label: 'Lookalike Risk', url: 'http://paypa1-security.login.verify-account.zip/reset.exe' },
];

const EMPTY_STATS: HistoryStats = {
  totalScans: 0,
  flaggedScans: 0,
  cleanScans: 0,
  averageRiskScore: 0,
};

function getInitials(name: string, email: string): string {
  const source = name.trim() || email.trim();
  const parts = source.split(/[\s.@_-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return source.slice(0, 2).toUpperCase() || 'LG';
}

export default function App() {
  const [authProvider, setAuthProvider] = useState<'supabase' | 'local'>('local');
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);

  const [view, setView] = useState<DashboardView>('analyzer');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // URL analyzer state
  const [urlInput, setUrlInput] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [activeReport, setActiveReport] = useState<UrlAnalysisRecord | null>(null);

  // History state
  const [historyRecords, setHistoryRecords] = useState<UrlAnalysisRecord[]>([]);
  const [stats, setStats] = useState<HistoryStats>(EMPTY_STATS);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskLevel | 'All'>('All');

  useEffect(() => {
    fetchAppConfig()
      .then((cfg) => setAuthProvider(cfg.authProvider))
      .catch(() => setAuthProvider('local'));
  }, []);

  const loadHistory = useCallback(
    async (authToken: string, search = '', filter: RiskLevel | 'All' = 'All') => {
      setHistoryLoading(true);
      setHistoryError(null);
      try {
        const result = await fetchHistory(authToken, {
          search,
          riskLevel: filter,
        });
        setHistoryRecords(result.records);
        setStats(result.stats);
      } catch (err) {
        setHistoryError(
          err instanceof Error ? err.message : 'Unable to load scan history.'
        );
      } finally {
        setHistoryLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (!token) return;
    const timer = window.setTimeout(() => {
      loadHistory(token, searchQuery, riskFilter);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [token, searchQuery, riskFilter, loadHistory]);

  const handleAuthenticated = (session: AuthSessionResponse) => {
    setToken(session.token);
    setUser(session.user);
    setView('analyzer');
    setActiveReport(null);
    setAnalyzeError(null);
  };

  const handleLogout = async () => {
    if (token) {
      await logoutAccount(token).catch(() => {});
    }
    setToken(null);
    setUser(null);
    setActiveReport(null);
    setHistoryRecords([]);
    setStats(EMPTY_STATS);
    setUrlInput('');
    setSearchQuery('');
    setRiskFilter('All');
    setMobileMenuOpen(false);
  };

  const runAnalysis = async (rawUrl: string) => {
    if (!token) return;
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      setAnalyzeError('Enter a URL to analyze.');
      return;
    }

    setAnalyzing(true);
    setAnalyzeError(null);
    try {
      const { analysis } = await analyzeUrlRequest(token, trimmed);
      setActiveReport(analysis);
      setUrlInput(analysis.url);
      setView('analyzer');
      await loadHistory(token, searchQuery, riskFilter);
    } catch (err) {
      setAnalyzeError(
        err instanceof Error ? err.message : 'Failed to analyze URL. Please try again.'
      );
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAnalyzeSubmit = async (event: FormEvent) => {
    event.preventDefault();
    await runAnalysis(urlInput);
  };

  const handleDeleteRecord = async (id: string) => {
    if (!token) return;
    await deleteHistoryRecord(token, id);
    if (activeReport?.id === id) {
      setActiveReport(null);
    }
    await loadHistory(token, searchQuery, riskFilter);
  };

  const navigateTo = (next: DashboardView) => {
    setView(next);
    setMobileMenuOpen(false);
  };

  if (!token || !user) {
    return (
      <AuthScreen
        authProvider={authProvider}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const pageMeta: Record<DashboardView, { breadcrumb: string }> = {
    analyzer: { breadcrumb: 'URL Analyzer' },
    history: { breadcrumb: 'Scan History' },
    setup: { breadcrumb: 'Setup Guide' },
  };

  const navItems: Array<{
    id: DashboardView;
    label: string;
    icon: typeof Shield;
  }> = [
    { id: 'analyzer', label: 'URL Analyzer', icon: Shield },
    { id: 'history', label: 'Scan History', icon: History },
    { id: 'setup', label: 'Setup Guide', icon: Database },
  ];

  const recentRecords = historyRecords.slice(0, 5);
  const initials = getInitials(user.fullName, user.email);

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-white lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-200 px-6">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-white">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
          </div>
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            LinkGuard
          </span>
        </div>

        <nav className="flex-1 space-y-1 p-4" aria-label="Dashboard navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-900 text-white shadow-xs'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4">
          <div className="flex items-center gap-3 px-2 pb-3">
            <div
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-slate-100 font-mono text-xs font-semibold text-slate-700 ring-1 ring-slate-200"
              aria-hidden="true"
            >
              {initials}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-semibold text-slate-900">
                {user.fullName || 'Account'}
              </div>
              <div className="truncate text-xs text-slate-500">{user.email}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center gap-2.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900"
          >
            <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/35"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-50 flex w-64 max-w-[82vw] flex-col border-r border-slate-200 bg-white">
            <div className="flex h-16 items-center justify-between border-b border-slate-200 px-5">
              <div className="flex items-center gap-2.5">
                <div className="flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-white">
                  <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                </div>
                <span className="text-base font-bold tracking-tight text-slate-900">
                  LinkGuard
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <nav className="flex-1 space-y-1 p-4" aria-label="Mobile navigation">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigateTo(item.id)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            <div className="border-t border-slate-200 p-4">
              <div className="flex items-center gap-3 px-2 pb-3">
                <div
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-slate-100 font-mono text-xs font-semibold text-slate-700 ring-1 ring-slate-200"
                  aria-hidden="true"
                >
                  {initials}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-semibold text-slate-900">
                    {user.fullName || 'Account'}
                  </div>
                  <div className="truncate text-xs text-slate-500">{user.email}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="flex w-full items-center gap-2.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Sign out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar breadcrumb contract */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-5 backdrop-blur-xs sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-2 text-slate-600 hover:bg-slate-100 hover:text-slate-900 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden text-slate-500 sm:inline whitespace-nowrap">
                Workspace
              </span>
              <span className="hidden text-slate-300 sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="truncate font-semibold text-slate-900">
                {pageMeta[view].breadcrumb}
              </h1>
            </div>
          </div>

          <button
            type="button"
            onClick={() => navigateTo(view === 'history' ? 'analyzer' : 'history')}
            className="shrink-0 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900 whitespace-nowrap"
          >
            {view === 'history' ? 'New Scan' : 'Scan History'}
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-5 py-8 sm:px-8">
          {view === 'analyzer' && (
            <div className="space-y-8">
              {/* Architectural Grid Analyzer Hero Panel */}
              <section className="no-print bg-workspace-grid rounded-xl border border-slate-200 p-6 shadow-xs shadow-slate-900/[0.02] sm:p-8">
                <div className="max-w-2xl">
                  <h2 className="text-2xl font-semibold tracking-tight text-slate-900 [text-wrap:balance]">
                    Inspect any URL for security risks
                  </h2>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
                    Evaluate protocol security, domain structure, and phishing indicators
                    without visiting the destination. Every report saves privately to your account.
                  </p>
                </div>

                <form
                  onSubmit={handleAnalyzeSubmit}
                  className="mt-6 flex flex-col gap-3 sm:flex-row"
                  noValidate
                >
                  <label htmlFor="url-input" className="sr-only">
                    URL to analyze
                  </label>
                  <input
                    id="url-input"
                    type="text"
                    inputMode="url"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    value={urlInput}
                    onChange={(e) => {
                      setUrlInput(e.target.value);
                      if (analyzeError) setAnalyzeError(null);
                    }}
                    placeholder="https://example.com/account/login"
                    className="block min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-4 py-3 font-mono text-sm text-slate-900 shadow-xs placeholder:font-sans placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                  <button
                    type="submit"
                    disabled={analyzing}
                    className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-slate-900 px-6 py-3 text-sm font-medium text-white shadow-xs transition-colors hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2 disabled:opacity-60 whitespace-nowrap"
                  >
                    {analyzing ? (
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <Shield className="h-4 w-4" aria-hidden="true" />
                    )}
                    <span>{analyzing ? 'Analyzing…' : 'Analyze URL'}</span>
                  </button>
                </form>

                {analyzeError && (
                  <p role="alert" className="mt-2.5 text-sm text-red-700">
                    {analyzeError}
                  </p>
                )}

                <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-500">
                  <span>Sample links:</span>
                  {SAMPLE_URLS.map((sample) => (
                    <button
                      key={sample.label}
                      type="button"
                      onClick={() => {
                        setUrlInput(sample.url);
                        runAnalysis(sample.url);
                      }}
                      className="font-medium text-slate-700 underline decoration-slate-300 underline-offset-4 transition-colors hover:text-slate-900 hover:decoration-slate-900"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>
              </section>

              {/* Full-width KPI summary row */}
              <section
                aria-label="Account scan summary"
                className="no-print grid grid-cols-2 divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white sm:grid-cols-4 sm:divide-x sm:divide-y-0"
              >
                <div className="p-5">
                  <div className="text-xs font-medium text-slate-500">Total scans</div>
                  <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                    {stats.totalScans}
                  </div>
                </div>
                <div className="p-5">
                  <div className="text-xs font-medium text-slate-500">Low risk</div>
                  <div className="mt-1.5 font-mono text-2xl font-semibold text-emerald-700 tabular-nums">
                    {stats.cleanScans}
                  </div>
                </div>
                <div className="p-5">
                  <div className="text-xs font-medium text-slate-500">High / Critical</div>
                  <div className="mt-1.5 font-mono text-2xl font-semibold text-red-700 tabular-nums">
                    {stats.flaggedScans}
                  </div>
                </div>
                <div className="p-5">
                  <div className="text-xs font-medium text-slate-500">Average risk</div>
                  <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                    {stats.averageRiskScore}
                    <span className="ml-1 text-xs font-normal text-slate-400">/100</span>
                  </div>
                </div>
              </section>

              {/* Active Analysis Report */}
              {activeReport && (
                <AnalysisReport
                  record={activeReport}
                  rescanning={analyzing}
                  onRescan={runAnalysis}
                  onDelete={handleDeleteRecord}
                />
              )}

              {/* Recent Scans Preview */}
              <section className="no-print">
                <div className="flex items-center justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900">
                    Recent scans
                  </h3>
                  {historyRecords.length > 0 && (
                    <button
                      type="button"
                      onClick={() => navigateTo('history')}
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 whitespace-nowrap"
                    >
                      <span>View all history</span>
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>

                {historyLoading && recentRecords.length === 0 ? (
                  <div className="mt-4 divide-y divide-slate-100 rounded-xl border border-slate-200 bg-white">
                    {Array.from({ length: 3 }).map((_, idx) => (
                      <div key={idx} className="px-5 py-4">
                        <div className="h-4 w-2/3 animate-pulse rounded bg-slate-100" />
                      </div>
                    ))}
                  </div>
                ) : recentRecords.length === 0 ? (
                  <div className="mt-4 rounded-xl border border-slate-200 bg-white px-6 py-10 text-center">
                    <p className="text-sm text-slate-600">
                      No URLs analyzed yet. Enter a link above or try one of the sample links to
                      generate your first security report.
                    </p>
                  </div>
                ) : (
                  <div className="mt-4 overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-xs shadow-slate-900/[0.02]">
                    <table className="min-w-full divide-y divide-slate-200 text-left">
                      <thead>
                        <tr className="bg-slate-50 text-xs font-medium text-slate-500">
                          <th className="px-5 py-3">URL</th>
                          <th className="px-4 py-3 text-right">Score</th>
                          <th className="px-4 py-3">Risk level</th>
                          <th className="hidden px-5 py-3 text-right sm:table-cell">
                            Scanned
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 text-sm">
                        {recentRecords.map((item) => (
                          <tr
                            key={item.id}
                            onClick={() => setActiveReport(item)}
                            className={`cursor-pointer transition-colors hover:bg-slate-50 ${
                              activeReport?.id === item.id ? 'bg-slate-50' : ''
                            }`}
                          >
                            <td className="max-w-xs px-5 py-3.5 sm:max-w-lg">
                              <div className="truncate font-mono text-xs font-medium text-slate-900">
                                {item.url}
                              </div>
                            </td>
                            <td className="px-4 py-3.5 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums">
                              {item.riskScore}
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap">
                              <span
                                className={`text-xs font-semibold ${getRiskTextClass(
                                  item.riskLevel
                                )}`}
                              >
                                {item.riskLevel}
                              </span>
                            </td>
                            <td className="hidden px-5 py-3.5 text-right text-xs text-slate-500 tabular-nums whitespace-nowrap sm:table-cell">
                              {formatScanTimestamp(item.createdAt)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          )}

          {view === 'history' && (
            <HistoryView
              records={historyRecords}
              loading={historyLoading}
              error={historyError}
              search={searchQuery}
              riskFilter={riskFilter}
              onSearchChange={setSearchQuery}
              onRiskFilterChange={setRiskFilter}
              onSelectRecord={(record) => {
                setActiveReport(record);
                navigateTo('analyzer');
              }}
              onRescan={runAnalysis}
              onDelete={handleDeleteRecord}
              onGoToAnalyzer={() => navigateTo('analyzer')}
            />
          )}

          {view === 'setup' && <SetupGuideView authProvider={authProvider} />}
        </main>
      </div>
    </div>
  );
}
