import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Wifi,
  AlertTriangle,
  Ban,
  Activity,
  TrendingUp,
  Eye,
} from 'lucide-react';
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';
import { statsApi, networkApi, alertApi } from '../services/api';
import { useWebSocket } from '../hooks/useWebSocket';
import NetworkCard from '../components/NetworkCard';
import RiskGauge from '../components/RiskGauge';
import AlertBanner from '../components/AlertBanner';
import LiveChart from '../components/LiveChart';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws';

const PIE_COLORS = ['#22c55e', '#f59e0b', '#ef4444'];

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [assessments, setAssessments] = useState([]);
  const [latestAlert, setLatestAlert] = useState(null);
  const [riskHistory, setRiskHistory] = useState([]);
  const [loading, setLoading] = useState(true);

  // Fetch initial data
  const fetchData = useCallback(async () => {
    try {
      const [statsRes, networksRes, alertsRes] = await Promise.all([
        statsApi.get(),
        networkApi.getAll(),
        alertApi.getAll({ limit: 5, dismissed: false }),
      ]);

      setStats(statsRes.data);
      setAssessments(networksRes.data.networks || []);

      const alerts = alertsRes.data.alerts || [];
      if (alerts.length > 0) {
        setLatestAlert(alerts[0]);
      }
    } catch (err) {
      console.error('Failed to fetch dashboard data:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // WebSocket for live updates
  const { isConnected } = useWebSocket(WS_URL, {
    onMessage: (msg) => {
      if (msg.type === 'scan_update') {
        const data = msg.data;
        setAssessments(data.assessments || []);

        // Update risk history chart
        if (data.assessments?.length > 0) {
          const maxScore = Math.max(
            ...data.assessments.map(a => a.weighted_score || 0)
          );
          setRiskHistory(prev => [
            ...prev.slice(-29),
            { value: maxScore, time: new Date().toLocaleTimeString() },
          ]);
        }

        // Re-fetch stats
        statsApi.get().then(res => setStats(res.data)).catch(() => {});
      }

      if (msg.type === 'alert') {
        setLatestAlert(msg.data);
      }
    },
  });

  // Compute pie chart data
  const pieData = stats ? [
    { name: 'Safe', value: stats.trusted_networks || 0 },
    { name: 'Warning', value: stats.suspicious_networks || 0 },
    { name: 'Blocked', value: stats.blocked_networks || 0 },
  ].filter(d => d.value > 0) : [];

  // Overall threat score (max of all current assessments)
  const maxRiskScore = assessments.length > 0
    ? Math.max(...assessments.map(a => a.weighted_score || 0))
    : 0;

  const statCards = [
    {
      label: 'Total Networks',
      value: stats?.total_networks || 0,
      icon: Wifi,
      color: 'text-primary-400',
      bg: 'bg-primary-500/15',
    },
    {
      label: 'Safe',
      value: stats?.trusted_networks || 0,
      icon: Shield,
      color: 'text-emerald-400',
      bg: 'bg-emerald-500/15',
    },
    {
      label: 'Suspicious',
      value: stats?.suspicious_networks || 0,
      icon: AlertTriangle,
      color: 'text-amber-400',
      bg: 'bg-amber-500/15',
    },
    {
      label: 'Blocked',
      value: stats?.blocked_networks || 0,
      icon: Ban,
      color: 'text-red-400',
      bg: 'bg-red-500/15',
    },
    {
      label: 'Active Alerts',
      value: stats?.active_alerts || 0,
      icon: Activity,
      color: 'text-orange-400',
      bg: 'bg-orange-500/15',
    },
    {
      label: 'Total Scans',
      value: stats?.total_scans || 0,
      icon: Eye,
      color: 'text-cyan-400',
      bg: 'bg-cyan-500/15',
    },
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="flex flex-col items-center gap-4">
          <div className="w-10 h-10 border-4 border-primary-500 border-t-transparent rounded-full animate-spin" />
          <p className="text-surface-200/60 text-sm">Loading dashboard...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Alert Banner */}
      {latestAlert && (
        <AlertBanner
          alert={latestAlert}
          onDismiss={() => setLatestAlert(null)}
        />
      )}

      {/* Stat Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {statCards.map((stat, i) => (
          <div key={i} className="stat-card" style={{ animationDelay: `${i * 50}ms` }}>
            <div className="flex items-center justify-between">
              <span className="text-xs text-surface-200/50 font-medium">
                {stat.label}
              </span>
              <div className={`w-8 h-8 rounded-lg ${stat.bg} flex items-center justify-center`}>
                <stat.icon className={`w-4 h-4 ${stat.color}`} />
              </div>
            </div>
            <span className={`text-2xl font-bold ${stat.color}`}>
              {stat.value}
            </span>
          </div>
        ))}
      </div>

      {/* Main grid: Gauge + Pie + Risk Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Level Gauge */}
        <div className="glass-card p-6 flex flex-col items-center justify-center">
          <h3 className="text-sm font-semibold text-surface-200/70 mb-6">
            Threat Level
          </h3>
          <RiskGauge score={maxRiskScore} size={160} strokeWidth={10} />
          <p className="text-xs text-surface-200/40 mt-4">
            Highest risk from {assessments.length} networks
          </p>
        </div>

        {/* Risk Distribution Pie */}
        <div className="glass-card p-6">
          <h3 className="text-sm font-semibold text-surface-200/70 mb-4">
            Network Distribution
          </h3>
          {pieData.length > 0 ? (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={80}
                  paddingAngle={4}
                  dataKey="value"
                  stroke="none"
                >
                  {pieData.map((entry, index) => (
                    <Cell
                      key={`cell-${index}`}
                      fill={PIE_COLORS[index % PIE_COLORS.length]}
                    />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'rgba(15, 23, 42, 0.9)',
                    border: '1px solid rgba(148,163,184,0.2)',
                    borderRadius: '12px',
                    color: '#fff',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-[200px] flex items-center justify-center text-sm text-surface-200/30">
              No data yet
            </div>
          )}
          <div className="flex justify-center gap-4 mt-2">
            {['Safe', 'Warning', 'Blocked'].map((name, i) => (
              <div key={name} className="flex items-center gap-1.5">
                <div
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: PIE_COLORS[i] }}
                />
                <span className="text-xs text-surface-200/50">{name}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Live Risk Chart */}
        <LiveChart
          data={riskHistory.slice(-1)}
          dataKey="value"
          title="Risk Score Timeline"
          color="#6366f1"
          yDomain={[0, 100]}
          unit=""
        />
      </div>

      {/* Detected Networks Grid */}
      <div>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Detected Networks</h2>
          <div className="flex items-center gap-2">
            <div className={`w-2 h-2 rounded-full ${
              isConnected ? 'bg-emerald-400 animate-pulse' : 'bg-red-400'
            }`} />
            <span className="text-xs text-surface-200/50">
              {isConnected ? 'Live' : 'Offline'}
            </span>
          </div>
        </div>

        {assessments.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {assessments.map((assessment, i) => (
              <NetworkCard
                key={assessment?.network?.bssid || i}
                assessment={assessment}
              />
            ))}
          </div>
        ) : (
          <div className="glass-card p-12 text-center">
            <Wifi className="w-12 h-12 text-surface-200/20 mx-auto mb-3" />
            <p className="text-surface-200/40">
              No networks detected yet. Scanning will begin shortly...
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
