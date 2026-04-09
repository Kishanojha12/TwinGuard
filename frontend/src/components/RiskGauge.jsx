import React from 'react';

/**
 * Circular risk gauge component displaying a 0-100 risk score.
 */
export default function RiskGauge({ score = 0, size = 120, strokeWidth = 8, label = 'Risk Score' }) {
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.min(score, 100) / 100;
  const dashOffset = circumference * (1 - progress);

  // Color based on score
  let color, bgColor, glowClass;
  if (score >= 70) {
    color = '#ef4444';
    bgColor = 'rgba(239, 68, 68, 0.1)';
    glowClass = 'drop-shadow-[0_0_8px_rgba(239,68,68,0.5)]';
  } else if (score >= 30) {
    color = '#f59e0b';
    bgColor = 'rgba(245, 158, 11, 0.1)';
    glowClass = 'drop-shadow-[0_0_8px_rgba(245,158,11,0.4)]';
  } else {
    color = '#22c55e';
    bgColor = 'rgba(34, 197, 94, 0.1)';
    glowClass = 'drop-shadow-[0_0_8px_rgba(34,197,94,0.4)]';
  }

  const riskLabel = score >= 70 ? 'BLOCK' : score >= 30 ? 'WARN' : 'SAFE';

  return (
    <div className="flex flex-col items-center gap-2">
      <div className={`relative ${glowClass}`} style={{ width: size, height: size }}>
        <svg width={size} height={size} className="transform -rotate-90">
          {/* Background track */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.1)"
            strokeWidth={strokeWidth}
          />
          {/* Progress arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-1000 ease-out"
          />
        </svg>

        {/* Center text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="text-2xl font-bold font-mono"
            style={{ color }}
          >
            {score.toFixed(0)}
          </span>
          <span className="text-[10px] uppercase tracking-wider font-semibold"
                style={{ color }}>
            {riskLabel}
          </span>
        </div>
      </div>
      <span className="text-xs text-surface-200/50">{label}</span>
    </div>
  );
}
