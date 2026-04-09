import React, { useState, useEffect, useCallback } from 'react';
import {
  Bell,
  Check,
  AlertTriangle,
  ShieldAlert,
  Filter,
  Trash2,
} from 'lucide-react';
import { alertApi } from '../services/api';
import { useWebSocket } from '../hooks/useWebSocket';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws';

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [filter, setFilter] = useState('active'); // active, dismissed, all
  const [loading, setLoading] = useState(true);

  const fetchAlerts = useCallback(async () => {
    try {
      const params = {};
      if (filter === 'active') params.dismissed = false;
      if (filter === 'dismissed') params.dismissed = true;

      const res = await alertApi.getAll(params);
      setAlerts(res.data.alerts || []);
    } catch (err) {
      console.error('Failed to fetch alerts:', err);
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  // Live alert updates
  useWebSocket(WS_URL, {
    onMessage: (msg) => {
      if (msg.type === 'alert') {
        setAlerts((prev) => [msg.data, ...prev]);
      }
    },
  });

  const handleDismiss = async (alertId) => {
    try {
      await alertApi.dismiss(alertId);
      setAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, dismissed: true } : a))
      );
    } catch (err) {
      console.error('Failed to dismiss alert:', err);
    }
  };

  const getAlertIcon = (level) => {
    switch (level) {
      case 'BLOCK':
        return <ShieldAlert className="w-5 h-5 text-red-400" />;
      case 'WARN':
        return <AlertTriangle className="w-5 h-5 text-amber-400" />;
      default:
        return <Bell className="w-5 h-5 text-primary-400" />;
    }
  };

  const getAlertStyle = (level) => {
    switch (level) {
      case 'BLOCK':
        return 'border-l-red-500 bg-red-500/5';
      case 'WARN':
        return 'border-l-amber-500 bg-amber-500/5';
      default:
        return 'border-l-primary-500 bg-primary-500/5';
    }
  };

  const formatTime = (dateStr) => {
    if (!dateStr) return '';
    const date = new Date(dateStr);
    const now = new Date();
    const diff = now - date;

    if (diff < 60000) return 'Just now';
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    return date.toLocaleDateString();
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="w-10 h-10 border-4 border-primary-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Alerts</h1>
          <p className="text-sm text-surface-200/50 mt-1">
            {alerts.filter((a) => !a.dismissed).length} active alerts
          </p>
        </div>
      </div>

      {/* Filter tabs */}
      <div className="flex gap-2">
        {[
          { key: 'active', label: 'Active', count: alerts.filter((a) => !a.dismissed).length },
          { key: 'dismissed', label: 'Dismissed' },
          { key: 'all', label: 'All' },
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setFilter(tab.key)}
            className={`
              px-4 py-2.5 rounded-xl text-xs font-semibold uppercase
              tracking-wider transition-all duration-200
              ${filter === tab.key
                ? 'gradient-primary text-white shadow-lg shadow-primary-500/25'
                : 'bg-surface-700/30 text-surface-200/60 hover:bg-surface-700/50'
              }
            `}
            id={`alert-filter-${tab.key}`}
          >
            {tab.label}
            {tab.count !== undefined && (
              <span className="ml-2 px-1.5 py-0.5 rounded-md bg-white/10">
                {tab.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Alert list */}
      <div className="space-y-3">
        {alerts.length === 0 ? (
          <div className="glass-card p-12 text-center">
            <Bell className="w-12 h-12 text-surface-200/20 mx-auto mb-3" />
            <p className="text-surface-200/40">
              {filter === 'active'
                ? 'No active alerts. Your networks look safe! 🎉'
                : 'No alerts found.'}
            </p>
          </div>
        ) : (
          alerts.map((alert, i) => (
            <div
              key={alert.id || i}
              className={`
                glass-card border-l-4 overflow-hidden transition-all duration-300
                ${getAlertStyle(alert.risk_level)}
                ${alert.dismissed ? 'opacity-50' : ''}
                animate-slide-up
              `}
              style={{ animationDelay: `${i * 50}ms` }}
            >
              <div className="p-5">
                <div className="flex items-start gap-4">
                  {/* Icon */}
                  <div className={`
                    w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0
                    ${alert.risk_level === 'BLOCK' ? 'bg-red-500/15' :
                      alert.risk_level === 'WARN' ? 'bg-amber-500/15' :
                      'bg-primary-500/15'}
                  `}>
                    {getAlertIcon(alert.risk_level)}
                  </div>

                  {/* Content */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <p className="font-semibold text-sm">
                          {alert.message || 'Suspicious activity detected'}
                        </p>
                        <div className="flex items-center gap-3 mt-1">
                          <span className="text-xs font-mono text-surface-200/50">
                            {alert.ssid} ({alert.bssid})
                          </span>
                          <span className={`
                            ${alert.risk_level === 'BLOCK' ? 'badge-block' :
                              alert.risk_level === 'WARN' ? 'badge-warn' :
                              'badge-allow'}
                          `}>
                            {alert.score?.toFixed(1)}/100
                          </span>
                        </div>
                      </div>

                      <span className="text-xs text-surface-200/40 flex-shrink-0">
                        {formatTime(alert.created_at)}
                      </span>
                    </div>

                    {/* Explanation details */}
                    {alert.details?.length > 0 && (
                      <div className="mt-3 space-y-1">
                        {alert.details.slice(0, 3).map((detail, j) => (
                          <p key={j} className="text-xs text-surface-200/50">
                            • {detail}
                          </p>
                        ))}
                        {alert.details.length > 3 && (
                          <p className="text-xs text-primary-400">
                            +{alert.details.length - 3} more details
                          </p>
                        )}
                      </div>
                    )}

                    {/* Actions */}
                    {!alert.dismissed && (
                      <div className="mt-3 flex gap-2">
                        <button
                          onClick={() => handleDismiss(alert.id)}
                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg
                                     bg-surface-700/30 text-xs font-medium
                                     hover:bg-surface-700/50 transition-colors"
                        >
                          <Check className="w-3.5 h-3.5" />
                          Dismiss
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
