import React from 'react';
import { Wifi, Lock, Unlock, Radio, AlertTriangle } from 'lucide-react';

/**
 * Network card — displays a single scanned network with risk indicator.
 */
export default function NetworkCard({ assessment, onClick }) {
  const network = assessment?.network || {};
  const riskLevel = assessment?.risk_level || 'ALLOW';
  const score = assessment?.weighted_score || 0;

  const riskConfig = {
    ALLOW: {
      badge: 'badge-allow',
      glow: '',
      icon: '✅',
      border: 'border-emerald-500/20',
      bg: 'hover:bg-emerald-500/5',
    },
    WARN: {
      badge: 'badge-warn',
      glow: 'glow-amber',
      icon: '⚠️',
      border: 'border-amber-500/30',
      bg: 'hover:bg-amber-500/5',
    },
    BLOCK: {
      badge: 'badge-block',
      glow: 'glow-red',
      icon: '🚨',
      border: 'border-red-500/30',
      bg: 'hover:bg-red-500/5',
    },
  };

  const config = riskConfig[riskLevel] || riskConfig.ALLOW;
  const isOpen = network.cipher === 'OPEN';

  return (
    <div
      onClick={onClick}
      className={`
        glass-card p-5 cursor-pointer transition-all duration-300
        border ${config.border} ${config.bg}
        hover:-translate-y-1 hover:shadow-2xl animate-fade-in
      `}
    >
      {/* Header row */}
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-3">
          <div className={`
            w-10 h-10 rounded-xl flex items-center justify-center
            ${riskLevel === 'BLOCK' ? 'bg-red-500/15' :
              riskLevel === 'WARN' ? 'bg-amber-500/15' : 'bg-emerald-500/15'}
          `}>
            <Wifi className={`w-5 h-5 ${
              riskLevel === 'BLOCK' ? 'text-red-400' :
              riskLevel === 'WARN' ? 'text-amber-400' : 'text-emerald-400'
            }`} />
          </div>
          <div>
            <h3 className="font-semibold text-white text-sm">
              {network.ssid || 'Unknown'}
            </h3>
            <p className="text-xs font-mono text-surface-200/60 mt-0.5">
              {network.bssid || '00:00:00:00:00:00'}
            </p>
          </div>
        </div>

        <span className={config.badge}>
          {riskLevel}
        </span>
      </div>

      {/* Info grid */}
      <div className="grid grid-cols-3 gap-3 mb-3">
        <div className="text-center">
          <p className="text-xs text-surface-200/50 mb-1">Signal</p>
          <p className="text-sm font-semibold font-mono">
            {network.rssi ? `${network.rssi.toFixed(0)} dBm` : 'N/A'}
          </p>
        </div>
        <div className="text-center">
          <p className="text-xs text-surface-200/50 mb-1">Channel</p>
          <p className="text-sm font-semibold font-mono">
            {network.channel || '?'}
          </p>
        </div>
        <div className="text-center">
          <p className="text-xs text-surface-200/50 mb-1">Security</p>
          <div className="flex items-center justify-center gap-1">
            {isOpen ? (
              <Unlock className="w-3 h-3 text-red-400" />
            ) : (
              <Lock className="w-3 h-3 text-emerald-400" />
            )}
            <p className="text-sm font-semibold">
              {network.cipher || '?'}
            </p>
          </div>
        </div>
      </div>

      {/* Risk score bar */}
      <div className="mt-3">
        <div className="flex items-center justify-between text-xs mb-1.5">
          <span className="text-surface-200/50">Risk Score</span>
          <span className={`font-bold ${
            score >= 70 ? 'text-red-400' :
            score >= 30 ? 'text-amber-400' : 'text-emerald-400'
          }`}>
            {score.toFixed(1)}/100
          </span>
        </div>
        <div className="h-1.5 bg-surface-700 rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-700 ${
              score >= 70 ? 'gradient-danger' :
              score >= 30 ? 'gradient-warning' : 'gradient-success'
            }`}
            style={{ width: `${Math.min(score, 100)}%` }}
          />
        </div>
      </div>

      {/* Warning indicators */}
      {riskLevel !== 'ALLOW' && assessment?.explanations?.length > 0 && (
        <div className="mt-3 flex items-start gap-2 p-2.5 rounded-lg bg-surface-700/30">
          <AlertTriangle className={`w-4 h-4 flex-shrink-0 mt-0.5 ${
            riskLevel === 'BLOCK' ? 'text-red-400' : 'text-amber-400'
          }`} />
          <p className="text-xs text-surface-200/70 line-clamp-2">
            {assessment.explanations.find(e =>
              e.includes('MISMATCH') || e.includes('ANOMALY') || e.includes('DOWNGRADE')
            ) || assessment.explanations[0]}
          </p>
        </div>
      )}
    </div>
  );
}
