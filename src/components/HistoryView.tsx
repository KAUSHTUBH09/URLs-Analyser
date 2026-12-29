import { useMemo, useState } from 'react';
import { Download, RefreshCw, Search, Trash2 } from 'lucide-react';
import type { RiskLevel, UrlAnalysisRecord } from '../../shared/types';
import { formatScanTimestamp, getRiskTextClass } from '../lib/format';

interface HistoryViewProps {
  records: UrlAnalysisRecord[];
  loading: boolean;
  error: string | null;
  search: string;
  riskFilter: RiskLevel | 'All';
  onSearchChange: (value: string) => void;
  onRiskFilterChange: (value: RiskLevel | 'All') => void;
  onSelectRecord: (record: UrlAnalysisRecord) => void;
  onRescan: (url: string) => void;
  onDelete: (id: string) => Promise<void>;
  onGoToAnalyzer: () => void;
}

type SortKey = 'newest' | 'score-desc' | 'score-asc' | 'host-asc';

const FILTER_OPTIONS: Array<RiskLevel | 'All'> = [
  'All',
  'Low',
  'Medium',
  'High',
  'Critical',
];

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  // Neutralize CSV spreadsheet formula injection characters
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function HistoryView({
  records,
  loading,
  error,
  search,
  riskFilter,
  onSearchChange,
  onRiskFilterChange,
  onSelectRecord,
  onRescan,
  onDelete,
  onGoToAnalyzer,
}: HistoryViewProps) {
  const [sortBy, setSortBy] = useState<SortKey>('newest');
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const sortedRecords = useMemo(() => {
    const copy = [...records];
    switch (sortBy) {
      case 'score-desc':
        copy.sort((a, b) => b.riskScore - a.riskScore);
        break;
      case 'score-asc':
        copy.sort((a, b) => a.riskScore - b.riskScore);
        break;
      case 'host-asc':
        copy.sort((a, b) => a.hostname.localeCompare(b.hostname));
        break;
      case 'newest':
      default:
        copy.sort(
          (a, b) =>
            new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        break;
    }
    return copy;
  }, [records, sortBy]);

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    try {
      await onDelete(id);
    } finally {
      setDeletingId(null);
      setConfirmId(null);
    }
  };

  const handleExportCsv = () => {
    const header = [
      'Scanned At',
      'URL',
      'Hostname',
      'Protocol',
      'Risk Score',
      'Risk Level',
      'Checks Passed',
      'Checks Total',
      'Summary',
    ];
    const rows = sortedRecords.map((item) =>
      [
        item.createdAt,
        item.url,
        item.hostname,
        item.protocol,
        item.riskScore,
        item.riskLevel,
        item.checksPassed,
        item.checksTotal,
        item.summary,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    const csv = [header.map(escapeCsvCell).join(','), ...rows].join('\r\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `linkguard-scan-history-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Toolbar: Search, Sort, CSV Export, and interactive risk filter */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative w-full sm:max-w-sm">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Filter by domain, URL, or verdict…"
              aria-label="Filter scan history"
              className="block w-full rounded-lg border border-slate-200 bg-white py-2 pr-3 pl-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="history-sort" className="sr-only">
              Sort scans
            </label>
            <select
              id="history-sort"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortKey)}
              className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
            >
              <option value="newest">Sort: Newest first</option>
              <option value="score-desc">Sort: Highest risk</option>
              <option value="score-asc">Sort: Lowest risk</option>
              <option value="host-asc">Sort: Domain A–Z</option>
            </select>

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={sortedRecords.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900 whitespace-nowrap disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1"
            role="group"
            aria-label="Filter by risk level"
          >
            {FILTER_OPTIONS.map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => onRiskFilterChange(option)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  riskFilter === option
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {option}
              </button>
            ))}
          </div>

          {!loading && (
            <span className="text-xs text-slate-500 tabular-nums">
              {sortedRecords.length} {sortedRecords.length === 1 ? 'scan' : 'scans'} shown
            </span>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          {error}
        </div>
      )}

      {/* History Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs shadow-slate-900/[0.02]">
        {loading ? (
          <div className="divide-y divide-slate-100">
            {Array.from({ length: 5 }).map((_, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between gap-4 px-5 py-4"
              >
                <div className="h-4 w-1/2 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-16 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-20 animate-pulse rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : sortedRecords.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <h3 className="text-base font-semibold text-slate-900">
              {search.trim() || riskFilter !== 'All'
                ? 'No matching scans found'
                : 'No scans saved yet'}
            </h3>
            <p className="mx-auto mt-1.5 max-w-sm text-sm text-slate-600">
              {search.trim() || riskFilter !== 'All'
                ? 'Try clearing your search query or switching the risk level filter.'
                : 'Analyze your first URL to see its risk score, detected signals, and safety recommendations here.'}
            </p>
            {search.trim() || riskFilter !== 'All' ? (
              <button
                type="button"
                onClick={() => {
                  onSearchChange('');
                  onRiskFilterChange('All');
                }}
                className="mt-5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                Clear filters
              </button>
            ) : (
              <button
                type="button"
                onClick={onGoToAnalyzer}
                className="mt-5 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                Analyze a URL
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left">
              <thead>
                <tr className="bg-slate-50 text-xs font-medium text-slate-500">
                  <th scope="col" className="px-5 py-3">
                    Analyzed URL
                  </th>
                  <th scope="col" className="px-4 py-3 text-right">
                    Score
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Risk level
                  </th>
                  <th scope="col" className="hidden px-4 py-3 sm:table-cell">
                    Checks
                  </th>
                  <th scope="col" className="hidden px-4 py-3 md:table-cell">
                    Scanned
                  </th>
                  <th scope="col" className="px-5 py-3 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {sortedRecords.map((item) => (
                  <tr
                    key={item.id}
                    className="transition-colors hover:bg-slate-50/80"
                  >
                    <td className="max-w-xs px-5 py-3.5 sm:max-w-md">
                      <button
                        type="button"
                        onClick={() => onSelectRecord(item)}
                        className="block max-w-full text-left focus-visible:outline-none focus-visible:underline"
                      >
                        <div className="truncate font-mono text-xs font-medium text-slate-900">
                          {item.url}
                        </div>
                        <div className="mt-0.5 truncate text-xs text-slate-500">
                          {item.hostname} · {item.protocol.replace(':', '')}
                        </div>
                      </button>
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono text-sm font-semibold text-slate-900 tabular-nums">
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
                    <td className="hidden px-4 py-3.5 font-mono text-xs text-slate-600 tabular-nums sm:table-cell">
                      {item.checksPassed}/{item.checksTotal}
                    </td>
                    <td className="hidden px-4 py-3.5 text-xs text-slate-500 tabular-nums whitespace-nowrap md:table-cell">
                      {formatScanTimestamp(item.createdAt)}
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap">
                      {confirmId === item.id ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleDelete(item.id)}
                            disabled={deletingId === item.id}
                            className="rounded bg-red-700 px-2 py-1 text-xs font-medium text-white hover:bg-red-800 disabled:opacity-60"
                          >
                            {deletingId === item.id ? '…' : 'Delete'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmId(null)}
                            className="rounded border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:text-slate-900"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onRescan(item.url)}
                            title="Re-scan URL"
                            aria-label={`Re-scan ${item.hostname}`}
                            className="rounded p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"
                          >
                            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmId(item.id)}
                            title="Delete scan"
                            aria-label={`Delete scan for ${item.hostname}`}
                            className="rounded p-1.5 text-slate-500 transition-colors hover:bg-red-50 hover:text-red-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
