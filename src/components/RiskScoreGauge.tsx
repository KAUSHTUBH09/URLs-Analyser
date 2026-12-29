import type { RiskLevel } from '../../shared/types';
import { getRiskLabel, getRiskStrokeColor, getRiskTextClass } from '../lib/format';

interface RiskScoreGaugeProps {
  score: number;
  level: RiskLevel;
}

export function RiskScoreGauge({ score, level }: RiskScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 58;
  const strokeWidth = 10;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;
  const strokeColor = getRiskStrokeColor(level);

  return (
    <div className="flex flex-col items-start gap-4">
      <div
        className="relative h-40 w-40 shrink-0"
        role="img"
        aria-label={`Risk score ${clamped} out of 100, ${getRiskLabel(level)}`}
      >
        <svg viewBox="0 0 148 148" className="h-full w-full -rotate-90">
          {/* Subtle precision outer track ring */}
          <circle
            cx="74"
            cy="74"
            r={68}
            fill="none"
            stroke="#e2e8f0"
            strokeWidth={1}
            strokeDasharray="2 5"
          />
          {/* Base arc */}
          <circle
            cx="74"
            cy="74"
            r={radius}
            fill="none"
            stroke="#f1f5f9"
            strokeWidth={strokeWidth}
          />
          {/* Active risk arc */}
          <circle
            cx="74"
            cy="74"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-[stroke-dashoffset] duration-300 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-4xl font-semibold tracking-tight text-slate-900 tabular-nums">
            {clamped}
          </span>
          <span className="mt-0.5 text-[11px] font-medium text-slate-500 tabular-nums">
            risk score / 100
          </span>
        </div>
      </div>

      <div>
        <div className={`text-lg font-semibold tracking-tight ${getRiskTextClass(level)}`}>
          {getRiskLabel(level)}
        </div>
        <div className="mt-1 text-xs text-slate-500 tabular-nums">
          Low 0–24 · Medium 25–49 · High 50–74 · Critical 75+
        </div>
      </div>
    </div>
  );
}
