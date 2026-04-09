import React, { useState } from 'react';
import {
  Settings as SettingsIcon,
  Save,
  Download,
  RotateCcw,
  Sliders,
} from 'lucide-react';
import { configApi, exportApi } from '../services/api';
import { useAuth } from '../contexts/AuthContext';

export default function Settings() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [settings, setSettings] = useState({
    scan_interval: 5,
    demo_mode: true,
    rssi_ema_alpha: 0.2,
    z_score_low: 1.5,
    z_score_high: 3.0,
    allow_max: 29,
    warn_max: 69,
  });
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);

  const handleSave = async () => {
    if (!isAdmin) return;
    setSaving(true);
    try {
      await configApi.update(settings);
      setMessage({ type: 'success', text: 'Configuration saved successfully' });
    } catch (err) {
      setMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to save configuration',
      });
    } finally {
      setSaving(false);
      setTimeout(() => setMessage(null), 3000);
    }
  };

  const handleExport = async (format, dataType) => {
    try {
      const res = await exportApi.download(format, dataType);
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute(
        'download',
        `twinguard_${dataType}_${Date.now()}.${format}`
      );
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Export failed:', err);
    }
  };

  const handleChange = (key, value) => {
    setSettings((prev) => ({ ...prev, [key]: value }));
  };

  return (
    <div className="space-y-6 animate-fade-in max-w-4xl">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold">Settings</h1>
        <p className="text-sm text-surface-200/50 mt-1">
          Configure detection thresholds and system behavior
        </p>
      </div>

      {/* Status message */}
      {message && (
        <div className={`
          p-4 rounded-xl text-sm font-medium animate-slide-up
          ${message.type === 'success'
            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
            : 'bg-red-500/15 text-red-400 border border-red-500/30'
          }
        `}>
          {message.text}
        </div>
      )}

      {/* Scanner Settings */}
      <div className="glass-card p-6">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-9 h-9 rounded-lg bg-primary-500/15 flex items-center justify-center">
            <Sliders className="w-5 h-5 text-primary-400" />
          </div>
          <div>
            <h2 className="font-semibold">Scanner Configuration</h2>
            <p className="text-xs text-surface-200/50">Scan interval and mode</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              Scan Interval (seconds)
            </label>
            <input
              type="number"
              value={settings.scan_interval}
              onChange={(e) => handleChange('scan_interval', parseInt(e.target.value) || 5)}
              className="input-field"
              min={1}
              max={60}
              disabled={!isAdmin}
              id="setting-scan-interval"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              Demo Mode
            </label>
            <button
              onClick={() => isAdmin && handleChange('demo_mode', !settings.demo_mode)}
              className={`
                w-full py-3 rounded-xl text-sm font-semibold transition-all duration-200
                ${settings.demo_mode
                  ? 'gradient-primary text-white shadow-lg shadow-primary-500/25'
                  : 'bg-surface-700/30 text-surface-200/60'
                }
              `}
              disabled={!isAdmin}
              id="setting-demo-mode"
            >
              {settings.demo_mode ? '✓ Demo Mode Active' : 'Demo Mode Off'}
            </button>
          </div>
        </div>
      </div>

      {/* Anomaly Detection Thresholds */}
      <div className="glass-card p-6">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-9 h-9 rounded-lg bg-amber-500/15 flex items-center justify-center">
            <SettingsIcon className="w-5 h-5 text-amber-400" />
          </div>
          <div>
            <h2 className="font-semibold">Anomaly Detection</h2>
            <p className="text-xs text-surface-200/50">RSSI and Z-score thresholds</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              EMA Alpha (α)
            </label>
            <input
              type="number"
              step="0.05"
              value={settings.rssi_ema_alpha}
              onChange={(e) => handleChange('rssi_ema_alpha', parseFloat(e.target.value) || 0.2)}
              className="input-field"
              min={0.05}
              max={1}
              disabled={!isAdmin}
              id="setting-ema-alpha"
            />
            <p className="text-xs text-surface-200/30 mt-1">
              EMA smoothing factor (0.05–1.0)
            </p>
          </div>

          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              Z-Score Low Threshold
            </label>
            <input
              type="number"
              step="0.1"
              value={settings.z_score_low}
              onChange={(e) => handleChange('z_score_low', parseFloat(e.target.value) || 1.5)}
              className="input-field"
              min={0.5}
              max={5}
              disabled={!isAdmin}
              id="setting-z-low"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              Z-Score High Threshold
            </label>
            <input
              type="number"
              step="0.1"
              value={settings.z_score_high}
              onChange={(e) => handleChange('z_score_high', parseFloat(e.target.value) || 3.0)}
              className="input-field"
              min={1}
              max={10}
              disabled={!isAdmin}
              id="setting-z-high"
            />
          </div>
        </div>
      </div>

      {/* Risk Scoring Thresholds */}
      <div className="glass-card p-6">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-9 h-9 rounded-lg bg-red-500/15 flex items-center justify-center">
            <SettingsIcon className="w-5 h-5 text-red-400" />
          </div>
          <div>
            <h2 className="font-semibold">Risk Scoring</h2>
            <p className="text-xs text-surface-200/50">Classification thresholds</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              ALLOW Max Score
            </label>
            <input
              type="number"
              value={settings.allow_max}
              onChange={(e) => handleChange('allow_max', parseInt(e.target.value) || 29)}
              className="input-field"
              min={0}
              max={100}
              disabled={!isAdmin}
              id="setting-allow-max"
            />
            <p className="text-xs text-surface-200/30 mt-1">
              Scores 0–{settings.allow_max} = ALLOW
            </p>
          </div>

          <div>
            <label className="block text-sm font-medium text-surface-200/70 mb-2">
              WARN Max Score
            </label>
            <input
              type="number"
              value={settings.warn_max}
              onChange={(e) => handleChange('warn_max', parseInt(e.target.value) || 69)}
              className="input-field"
              min={0}
              max={100}
              disabled={!isAdmin}
              id="setting-warn-max"
            />
            <p className="text-xs text-surface-200/30 mt-1">
              Scores {settings.allow_max + 1}–{settings.warn_max} = WARN,{' '}
              {settings.warn_max + 1}+ = BLOCK
            </p>
          </div>
        </div>
      </div>

      {/* Actions */}
      <div className="flex items-center justify-between">
        {/* Save */}
        <div className="flex gap-3">
          {isAdmin && (
            <button
              onClick={handleSave}
              disabled={saving}
              className="btn-primary flex items-center gap-2"
              id="save-settings"
            >
              <Save className="w-4 h-4" />
              {saving ? 'Saving...' : 'Save Changes'}
            </button>
          )}
        </div>

        {/* Export */}
        <div className="flex gap-2">
          <button
            onClick={() => handleExport('json', 'scans')}
            className="btn-secondary flex items-center gap-2 text-sm"
            id="export-json"
          >
            <Download className="w-4 h-4" />
            Export JSON
          </button>
          <button
            onClick={() => handleExport('csv', 'scans')}
            className="btn-secondary flex items-center gap-2 text-sm"
            id="export-csv"
          >
            <Download className="w-4 h-4" />
            Export CSV
          </button>
        </div>
      </div>

      {!isAdmin && (
        <div className="text-center text-sm text-surface-200/40 py-4">
          ℹ️ Admin access required to modify settings
        </div>
      )}
    </div>
  );
}
