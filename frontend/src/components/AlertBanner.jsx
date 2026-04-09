import React, { useState, useEffect } from 'react';
import { AlertTriangle, X, ShieldAlert } from 'lucide-react';

/**
 * Alert banner displayed at the top of the page for critical threats.
 */
export default function AlertBanner({ alert, onDismiss }) {
  const [visible, setVisible] = useState(true);

  if (!alert || !visible) return null;

  const isBlock = alert.risk_level === 'BLOCK';

  const handleDismiss = () => {
    setVisible(false);
    onDismiss?.(alert.id);
  };

  return (
    <div className={`
      relative overflow-hidden rounded-xl mb-4 animate-slide-up
      ${isBlock
        ? 'bg-gradient-to-r from-red-900/40 via-red-800/30 to-red-900/40 border border-red-500/30'
        : 'bg-gradient-to-r from-amber-900/30 via-amber-800/20 to-amber-900/30 border border-amber-500/30'
      }
    `}>
      {/* Animated glow line */}
      <div className={`absolute top-0 left-0 right-0 h-0.5 ${
        isBlock ? 'gradient-danger' : 'gradient-warning'
      }`} />

      <div className="flex items-center gap-4 p-4">
        <div className={`
          w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0
          ${isBlock ? 'bg-red-500/20' : 'bg-amber-500/20'}
        `}>
          {isBlock ? (
            <ShieldAlert className="w-5 h-5 text-red-400" />
          ) : (
            <AlertTriangle className="w-5 h-5 text-amber-400" />
          )}
        </div>

        <div className="flex-1 min-w-0">
          <p className={`text-sm font-semibold ${
            isBlock ? 'text-red-300' : 'text-amber-300'
          }`}>
            {alert.message || 'Suspicious network detected'}
          </p>
          <p className="text-xs text-surface-200/60 mt-0.5 truncate">
            {alert.ssid} ({alert.bssid}) — Score: {alert.score?.toFixed(1)}/100
          </p>
        </div>

        <button
          onClick={handleDismiss}
          className="p-2 rounded-lg hover:bg-surface-700/50 transition-colors"
        >
          <X className="w-4 h-4 text-surface-200/60" />
        </button>
      </div>
    </div>
  );
}
