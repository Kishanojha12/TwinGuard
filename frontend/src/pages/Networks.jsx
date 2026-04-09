import React, { useState, useEffect, useCallback } from 'react';
import {
  Wifi,
  Search,
  Filter,
  ChevronDown,
  ChevronUp,
  Lock,
  Unlock,
  Shield,
  ShieldOff,
  Info,
} from 'lucide-react';
import { networkApi, trustedApi } from '../services/api';
import { useWebSocket } from '../hooks/useWebSocket';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws';

export default function Networks() {
  const [assessments, setAssessments] = useState([]);
  const [trustedProfiles, setTrustedProfiles] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterLevel, setFilterLevel] = useState('ALL');
  const [expandedRow, setExpandedRow] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchData = useCallback(async () => {
    try {
      const [netRes, trustRes] = await Promise.all([
        networkApi.getAll(),
        trustedApi.getAll(),
      ]);
      setAssessments(netRes.data.networks || []);
      setTrustedProfiles(trustRes.data.profiles || []);
    } catch (err) {
      console.error('Failed to fetch networks:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Live updates
  useWebSocket(WS_URL, {
    onMessage: (msg) => {
      if (msg.type === 'scan_update') {
        setAssessments(msg.data.assessments || []);
      }
    },
  });

  // Filter & search
  const filtered = assessments.filter((a) => {
    const net = a.network || {};
    const matchesSearch =
      !searchTerm ||
      net.ssid?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      net.bssid?.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesFilter =
      filterLevel === 'ALL' || a.risk_level === filterLevel;

    return matchesSearch && matchesFilter;
  });

  const handleTrust = async (ssid) => {
    try {
      await trustedApi.add({
        ssid,
        known_bssids: [],
        channel: 0,
        cipher: 'UNKNOWN',
        baseline_rssi: -50,
      });
      fetchData();
    } catch (err) {
      console.error('Failed to trust network:', err);
    }
  };

  const handleUntrust = async (ssid) => {
    try {
      await trustedApi.remove(ssid);
      fetchData();
    } catch (err) {
      console.error('Failed to untrust network:', err);
    }
  };

  const getRiskBadge = (level) => {
    switch (level) {
      case 'BLOCK': return 'badge-block';
      case 'WARN': return 'badge-warn';
      default: return 'badge-allow';
    }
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
          <h1 className="text-2xl font-bold">Networks</h1>
          <p className="text-sm text-surface-200/50 mt-1">
            {filtered.length} of {assessments.length} networks
          </p>
        </div>
      </div>

      {/* Search & Filter */}
      <div className="flex items-center gap-4">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-surface-200/30" />
          <input
            type="text"
            placeholder="Search by SSID or BSSID..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="input-field pl-10"
            id="network-search"
          />
        </div>

        <div className="flex gap-2">
          {['ALL', 'ALLOW', 'WARN', 'BLOCK'].map((level) => (
            <button
              key={level}
              onClick={() => setFilterLevel(level)}
              className={`
                px-4 py-2.5 rounded-xl text-xs font-semibold uppercase
                tracking-wider transition-all duration-200
                ${filterLevel === level
                  ? 'gradient-primary text-white shadow-lg shadow-primary-500/25'
                  : 'bg-surface-700/30 text-surface-200/60 hover:bg-surface-700/50'
                }
              `}
              id={`filter-${level.toLowerCase()}`}
            >
              {level}
            </button>
          ))}
        </div>
      </div>

      {/* Networks Table */}
      <div className="glass-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-surface-700/50">
                <th className="table-header">Network</th>
                <th className="table-header">BSSID</th>
                <th className="table-header">Signal</th>
                <th className="table-header">Channel</th>
                <th className="table-header">Security</th>
                <th className="table-header">Risk</th>
                <th className="table-header">Score</th>
                <th className="table-header">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="text-center py-12 text-surface-200/30">
                    No networks match your filters
                  </td>
                </tr>
              ) : (
                filtered.map((assessment, i) => {
                  const net = assessment.network || {};
                  const isExpanded = expandedRow === i;
                  const isTrusted = trustedProfiles.some(
                    (p) => p.ssid === net.ssid
                  );

                  return (
                    <React.Fragment key={`${net.bssid}-${i}`}>
                      <tr
                        className={`table-row cursor-pointer ${
                          isExpanded ? 'bg-surface-700/20' : ''
                        }`}
                        onClick={() => setExpandedRow(isExpanded ? null : i)}
                      >
                        <td className="table-cell">
                          <div className="flex items-center gap-3">
                            <Wifi className={`w-4 h-4 ${
                              assessment.risk_level === 'BLOCK' ? 'text-red-400' :
                              assessment.risk_level === 'WARN' ? 'text-amber-400' :
                              'text-emerald-400'
                            }`} />
                            <div>
                              <span className="font-medium">{net.ssid || 'Hidden'}</span>
                              {isTrusted && (
                                <Shield className="inline-block w-3 h-3 text-primary-400 ml-1.5" />
                              )}
                            </div>
                          </div>
                        </td>
                        <td className="table-cell font-mono text-xs text-surface-200/60">
                          {net.bssid}
                        </td>
                        <td className="table-cell">
                          <span className={`font-mono text-sm ${
                            net.rssi > -50 ? 'text-emerald-400' :
                            net.rssi > -70 ? 'text-amber-400' : 'text-red-400'
                          }`}>
                            {net.rssi?.toFixed(0)} dBm
                          </span>
                        </td>
                        <td className="table-cell font-mono">{net.channel}</td>
                        <td className="table-cell">
                          <div className="flex items-center gap-1.5">
                            {net.cipher === 'OPEN' ? (
                              <Unlock className="w-3.5 h-3.5 text-red-400" />
                            ) : (
                              <Lock className="w-3.5 h-3.5 text-emerald-400" />
                            )}
                            <span className="text-xs">{net.cipher}</span>
                          </div>
                        </td>
                        <td className="table-cell">
                          <span className={getRiskBadge(assessment.risk_level)}>
                            {assessment.risk_level}
                          </span>
                        </td>
                        <td className="table-cell">
                          <span className={`font-bold font-mono ${
                            assessment.weighted_score >= 70 ? 'text-red-400' :
                            assessment.weighted_score >= 30 ? 'text-amber-400' :
                            'text-emerald-400'
                          }`}>
                            {assessment.weighted_score?.toFixed(1)}
                          </span>
                        </td>
                        <td className="table-cell">
                          <div className="flex items-center gap-2">
                            {isExpanded ? (
                              <ChevronUp className="w-4 h-4 text-surface-200/40" />
                            ) : (
                              <ChevronDown className="w-4 h-4 text-surface-200/40" />
                            )}
                          </div>
                        </td>
                      </tr>

                      {/* Expanded detail row */}
                      {isExpanded && (
                        <tr className="bg-surface-700/10">
                          <td colSpan={8} className="px-6 py-4">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                              {/* Score breakdown */}
                              <div className="space-y-3">
                                <h4 className="text-sm font-semibold flex items-center gap-2">
                                  <Info className="w-4 h-4 text-primary-400" />
                                  Score Breakdown
                                </h4>
                                <div className="space-y-2">
                                  {[
                                    { label: 'Fingerprint', value: assessment.fingerprint_score, max: 100 },
                                    { label: 'RSSI', value: assessment.rssi_score, max: 100 },
                                    { label: 'Certificate', value: assessment.certificate_score, max: 100 },
                                    { label: 'Behavioral', value: assessment.behavioral_score, max: 100 },
                                  ].map((item) => (
                                    <div key={item.label} className="flex items-center gap-3">
                                      <span className="text-xs text-surface-200/50 w-20">
                                        {item.label}
                                      </span>
                                      <div className="flex-1 h-1.5 bg-surface-700 rounded-full overflow-hidden">
                                        <div
                                          className={`h-full rounded-full ${
                                            (item.value || 0) >= 70 ? 'gradient-danger' :
                                            (item.value || 0) >= 30 ? 'gradient-warning' :
                                            'gradient-success'
                                          }`}
                                          style={{ width: `${Math.min(item.value || 0, 100)}%` }}
                                        />
                                      </div>
                                      <span className="text-xs font-mono w-8 text-right">
                                        {(item.value || 0).toFixed(0)}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              </div>

                              {/* Explanations */}
                              <div className="space-y-3">
                                <h4 className="text-sm font-semibold">Explanations</h4>
                                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                                  {(assessment.explanations || []).map((exp, j) => (
                                    <p key={j} className="text-xs text-surface-200/60 leading-relaxed">
                                      • {exp}
                                    </p>
                                  ))}
                                </div>

                                {/* Trust action */}
                                <div className="pt-2 flex gap-2">
                                  {isTrusted ? (
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handleUntrust(net.ssid);
                                      }}
                                      className="btn-secondary text-xs py-2 px-4 flex items-center gap-2"
                                    >
                                      <ShieldOff className="w-3.5 h-3.5" />
                                      Untrust
                                    </button>
                                  ) : (
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handleTrust(net.ssid);
                                      }}
                                      className="btn-primary text-xs py-2 px-4 flex items-center gap-2"
                                    >
                                      <Shield className="w-3.5 h-3.5" />
                                      Trust Network
                                    </button>
                                  )}
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
