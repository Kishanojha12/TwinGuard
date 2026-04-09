import React, { useState, useEffect, useRef } from 'react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Area,
  AreaChart,
} from 'recharts';

/**
 * Live chart component showing real-time RSSI or risk score data.
 */
export default function LiveChart({
  data = [],
  dataKey = 'value',
  title = 'Live Data',
  color = '#6366f1',
  yDomain,
  unit = '',
  maxPoints = 30,
  type = 'area',
}) {
  const [chartData, setChartData] = useState([]);

  useEffect(() => {
    if (data.length > 0) {
      setChartData(prev => {
        const updated = [...prev, ...data.map((d, i) => ({
          ...d,
          time: new Date().toLocaleTimeString('en-US', {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          }),
        }))];
        return updated.slice(-maxPoints);
      });
    }
  }, [data, maxPoints]);

  const CustomTooltip = ({ active, payload, label }) => {
    if (!active || !payload?.length) return null;

    return (
      <div className="glass-card p-3 min-w-[140px] !bg-surface-800/90">
        <p className="text-xs text-surface-200/60 mb-1">{label}</p>
        <p className="text-sm font-semibold" style={{ color }}>
          {payload[0].value?.toFixed(1)}{unit}
        </p>
        {payload[0].payload?.ssid && (
          <p className="text-xs text-surface-200/50 mt-1">
            {payload[0].payload.ssid}
          </p>
        )}
      </div>
    );
  };

  return (
    <div className="glass-card p-5">
      <h3 className="text-sm font-semibold text-surface-200/70 mb-4">{title}</h3>

      {chartData.length === 0 ? (
        <div className="h-48 flex items-center justify-center text-sm text-surface-200/30">
          Waiting for data...
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={200}>
          {type === 'area' ? (
            <AreaChart data={chartData}>
              <defs>
                <linearGradient id={`gradient-${dataKey}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={color} stopOpacity={0.3} />
                  <stop offset="95%" stopColor={color} stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" />
              <XAxis
                dataKey="time"
                tick={{ fill: 'rgba(148,163,184,0.4)', fontSize: 10 }}
                axisLine={{ stroke: 'rgba(148,163,184,0.1)' }}
                tickLine={false}
              />
              <YAxis
                domain={yDomain || ['auto', 'auto']}
                tick={{ fill: 'rgba(148,163,184,0.4)', fontSize: 10 }}
                axisLine={{ stroke: 'rgba(148,163,184,0.1)' }}
                tickLine={false}
                width={40}
              />
              <Tooltip content={<CustomTooltip />} />
              <Area
                type="monotone"
                dataKey={dataKey}
                stroke={color}
                strokeWidth={2}
                fill={`url(#gradient-${dataKey})`}
                dot={false}
                activeDot={{
                  r: 4,
                  fill: color,
                  stroke: '#0f172a',
                  strokeWidth: 2,
                }}
              />
            </AreaChart>
          ) : (
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" />
              <XAxis
                dataKey="time"
                tick={{ fill: 'rgba(148,163,184,0.4)', fontSize: 10 }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                domain={yDomain || ['auto', 'auto']}
                tick={{ fill: 'rgba(148,163,184,0.4)', fontSize: 10 }}
                axisLine={false}
                tickLine={false}
                width={40}
              />
              <Tooltip content={<CustomTooltip />} />
              <Line
                type="monotone"
                dataKey={dataKey}
                stroke={color}
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4, fill: color }}
              />
            </LineChart>
          )}
        </ResponsiveContainer>
      )}
    </div>
  );
}
