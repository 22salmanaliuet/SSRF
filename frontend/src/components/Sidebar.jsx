import React, { useState, useEffect } from 'react';
import { NavLink } from 'react-router-dom';
import axios from 'axios';
import {
  LayoutDashboard,
  ScanSearch,
  ShieldAlert,
  Library,
  FileText,
  Target,
  Shield
} from 'lucide-react';

const Sidebar = () => {
  const [apiOnline, setApiOnline] = useState(null);
  const [latencyMs, setLatencyMs] = useState(null);

  useEffect(() => {
    let cancelled = false;
    const checkHealth = () => {
      const start = performance.now();
      axios.get('http://localhost:8000/', { timeout: 3000 })
        .then(() => {
          if (!cancelled) {
            setApiOnline(true);
            setLatencyMs(Math.max(1, Math.round(performance.now() - start)));
          }
        })
        .catch(() => {
          if (!cancelled) {
            setApiOnline(false);
            setLatencyMs(null);
          }
        });
    };
    checkHealth();
    const interval = setInterval(checkHealth, 15000);
    return () => { cancelled = true; clearInterval(interval); };
  }, []);

  const navItems = [
    { path: '/', name: 'Dashboard', icon: <LayoutDashboard size={18} /> },
    { path: '/scanner', name: 'Scanner', icon: <ScanSearch size={18} /> },
    { path: '/exploiter', name: 'Active Exploiter', icon: <Target size={18} /> },
    { path: '/defense', name: 'Defense Tester', icon: <ShieldAlert size={18} /> },
    { path: '/payloads', name: 'Payload Library', icon: <Library size={18} /> },
    { path: '/reports', name: 'Reports', icon: <FileText size={18} /> },
  ];

  return (
    <aside className="w-60 bg-[#0B0E14] border-r border-white/[0.08] flex flex-col h-full shrink-0 select-none">
      {/* Brand Lockup */}
      <div className="px-5 py-5 border-b border-white/[0.06]">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-blue-500/15 border border-blue-500/25 flex items-center justify-center text-blue-400 shadow-[inset_0_1px_0_0_rgba(59,130,246,0.2)]">
            <Shield size={18} />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white leading-none">SEDF</h1>
            <p className="text-[10px] text-slate-400 mt-1 uppercase tracking-[0.16em] font-medium">
              SSRF Framework
            </p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-4 px-3">
        <ul className="space-y-1">
          {navItems.map((item) => (
            <li key={item.path}>
              <NavLink
                to={item.path}
                className={({ isActive }) =>
                  `relative flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-all duration-150 border ${
                    isActive
                      ? 'bg-blue-500/10 text-blue-400 border-blue-500/25 font-medium shadow-[inset_0_1px_0_0_rgba(59,130,246,0.15)]'
                      : 'text-slate-400 border-transparent hover:text-slate-100 hover:bg-white/[0.04]'
                  }`
                }
              >
                {item.icon}
                <span>{item.name}</span>
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>

      {/* Footer Status */}
      <div className="p-4 border-t border-white/[0.06] space-y-3">
        <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-[#090B10] border border-white/[0.07]">
          <div className="flex items-center gap-2">
            <span className={`relative flex h-2 w-2 ${apiOnline === null ? 'animate-pulse' : ''}`}>
              {apiOnline && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60" />
              )}
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  apiOnline === null ? 'bg-slate-600' : apiOnline ? 'bg-emerald-400' : 'bg-red-500'
                }`}
              />
            </span>
            <span className="text-[11px] font-medium text-slate-300">
              {apiOnline === null ? 'Checking API...' : apiOnline ? 'API Connected' : 'API Offline'}
            </span>
          </div>
          {apiOnline && latencyMs !== null && (
            <span className="font-mono text-[11px] text-emerald-400 tabular-nums">{latencyMs}ms</span>
          )}
        </div>
        <div className="text-[11px] text-slate-500 px-1 leading-relaxed">
          SEDF v1.0.0 &bull; FYP UET Peshawar
        </div>
      </div>
    </aside>
  );
};

export default Sidebar;
