import { useState } from 'react';
import { Check, Copy, RefreshCw, Trash2 } from 'lucide-react';
import type { UrlAnalysisRecord } from '../../shared/types';
import {
  formatScanTimestamp,
  getSeverityMeta,
  parseSafeDisplayParts,
} from '../lib/format';
import { RiskScoreGauge } from './RiskScoreGauge';

interface AnalysisReportProps {
  record: UrlAnalysisRecord;
  rescanning: boolean;
  onRescan: (url: string) => void;
  onDelete: (id: string) => Promise<void>;
}

export function AnalysisReport({
  record,
  rescanning,
  onRescan,
  onDelete,
}: AnalysisReportProps) {
  const [copied, setCopied] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const parts = parseSafeDisplayParts(record.url, record.protocol, record.hostname);
  const flaggedCount = record.findings.filter((f) => f.severity !== 'pass').length;

  const handleCopyUrl = async () => {
    try {
      await navigator.clipboard.writeText(record.url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const handleConfirmDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(record.id);
    } finally {
      setDeleting(false);
      setConfirmingDelete(false);
    }
  };

  return (
    <section
      aria-label="URL security analysis report"
      className="rounded-xl border border-slate-200 bg-white"
    >
      {/* Report header */}
      <div className="flex flex-col gap-4 border-b border-slate-200 px-6 py-5 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500">
            <span>Scan report</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{formatScanTimestamp(record.createdAt)}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {record.checksPassed} / {record.checksTotal} checks passed
            </span>
          </div>
          {/* Render URL safely as non-clickable monospace text to prevent accidental navigation */}
          <p className="mt-2 break-all font-mono text-sm font-medium text-slate-900 select-all">
            {record.url}
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyUrl}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900 whitespace-nowrap"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{copied ? 'Copied' : 'Copy URL'}</span>
          </button>

          <button
            type="button"
            onClick={() => onRescan(record.url)}
            disabled={rescanning}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900 whitespace-nowrap disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Re-scan</span>
          </button>

          {confirmingDelete ? (
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                onClick={handleConfirmDelete}
                disabled={deleting}
                className="rounded-lg bg-red-700 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-red-800 whitespace-nowrap disabled:opacity-60"
              >
                {deleting ? 'Deleting…' : 'Confirm delete'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmingDelete(false)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmingDelete(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:border-red-200 hover:text-red-700 whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Delete</span>
            </button>
          )}
        </div>
      </div>

      {/* Main split content: score left, breakdown & findings right */}
      <div className="grid grid-cols-1 divide-y divide-slate-200 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* Summary & Gauge */}
        <div className="p-6 lg:col-span-4">
          <RiskScoreGauge score={record.riskScore} level={record.riskLevel} />
          <p className="mt-5 text-sm leading-relaxed text-slate-700">
            {record.summary}
          </p>

          <div className="mt-6 border-t border-slate-200 pt-5">
            <h3 className="text-sm font-semibold text-slate-900">
              Parsed components
            </h3>
            <dl className="mt-3 space-y-2.5 text-xs">
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Protocol</dt>
                <dd className="font-mono text-slate-900">{parts.protocol}</dd>
              </div>
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Host</dt>
                <dd className="max-w-[200px] truncate font-mono text-slate-900" title={parts.hostname}>
                  {parts.hostname}
                </dd>
              </div>
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Port</dt>
                <dd className="font-mono text-slate-900 tabular-nums">{parts.port}</dd>
              </div>
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Subdomains</dt>
                <dd className="font-mono text-slate-900 tabular-nums">{parts.subdomainCount}</dd>
              </div>
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Query keys</dt>
                <dd className="font-mono text-slate-900 tabular-nums">{parts.queryParamCount}</dd>
              </div>
              <div className="flex items-baseline justify-between gap-4">
                <dt className="text-slate-500">Path</dt>
                <dd className="max-w-[200px] truncate font-mono text-slate-900" title={parts.pathname}>
                  {parts.pathname || '/'}
                </dd>
              </div>
            </dl>
          </div>
        </div>

        {/* Findings & Recommendations */}
        <div className="divide-y divide-slate-200 lg:col-span-8">
          <div className="p-6">
            <div className="flex items-baseline justify-between gap-4">
              <h3 className="text-sm font-semibold text-slate-900">
                Security checks
              </h3>
              <span className="text-xs text-slate-500 tabular-nums">
                {flaggedCount} flagged · {record.checksPassed} passed
              </span>
            </div>

            <div className="mt-4 divide-y divide-slate-100 border-t border-slate-200">
              {record.findings.map((finding) => {
                const severity = getSeverityMeta(finding.severity);
                return (
                  <div
                    key={finding.id}
                    className="grid grid-cols-1 gap-1.5 py-3.5 sm:grid-cols-12 sm:items-start sm:gap-4"
                  >
                    <div className="sm:col-span-2">
                      <span className={`text-xs font-semibold ${severity.textClass}`}>
                        {severity.label}
                      </span>
                      <div className="text-xs text-slate-500">{finding.category}</div>
                    </div>
                    <div className="sm:col-span-8">
                      <div className="text-sm font-medium text-slate-900">
                        {finding.title}
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-600">
                        {finding.detail}
                      </p>
                    </div>
                    <div className="font-mono text-xs text-slate-500 tabular-nums sm:col-span-2 sm:text-right">
                      {finding.points > 0 ? `+${finding.points} pts` : '0 pts'}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="p-6">
            <h3 className="text-sm font-semibold text-slate-900">
              Recommendations
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-700">
              {record.recommendations.map((rec, index) => (
                <li key={index} className="flex items-start gap-3">
                  <span className="mt-0.5 font-mono text-xs text-slate-400 tabular-nums">
                    {String(index + 1).padStart(2, '0')}
                  </span>
                  <span className="leading-relaxed">{rec}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
