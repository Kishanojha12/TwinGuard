import React, { useState, useEffect } from 'react';
import { Activity, Wifi, WifiOff } from 'lucide-react';
import { useWebSocket } from '../hooks/useWebSocket';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws';

export default function Header() {
  const [scanTime, setScanTime] = useState(null);
  const [networkCount, setNetworkCount] = useState(0);

  const { isConnected, lastMessage } = useWebSocket(WS_URL, {
    onMessage: (msg) => {
      if (msg.type === 'scan_update') {
        setScanTime(new Date().toLocaleTimeString());
        setNetworkCount(msg.data?.count || 0);
      }
    },
  });

  return (
    <header className="h-16 flex items-center justify-between px-6 border-b border-surface-700/50 bg-surface-800/30 backdrop-blur-sm">
      {/* Left — Status */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <div className={`relative w-2.5 h-2.5 rounded-full ${
            isConnected ? 'bg-emerald-400 glow-green' : 'bg-red-400 glow-red'
          }`}>
            {isConnected && (
              <span className="absolute inset-0 rounded-full bg-emerald-400 animate-ping opacity-75" />
            )}
          </div>
          <span className="text-sm text-surface-200">
            {isConnected ? 'Live Monitoring' : 'Disconnected'}
          </span>
        </div>

        {scanTime && (
          <div className="flex items-center gap-2 text-xs text-surface-200/60">
            <Activity className="w-3.5 h-3.5" />
            <span>Last scan: {scanTime}</span>
          </div>
        )}
      </div>

      {/* Right — Network count */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface-700/30">
          {isConnected ? (
            <Wifi className="w-4 h-4 text-primary-400" />
          ) : (
            <WifiOff className="w-4 h-4 text-red-400" />
          )}
          <span className="text-sm font-medium">{networkCount}</span>
          <span className="text-xs text-surface-200/60">networks</span>
        </div>
      </div>
    </header>
  );
}
