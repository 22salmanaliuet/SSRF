import React, { useState, useEffect } from 'react';
import { NavLink } from 'react-router-dom';
import axios from 'axios';
import {
  LayoutDashboard,
  ScanSearch,
  ShieldAlert,
  Library,
  FileText,
  Target
} from 'lucide-react';

const Sidebar = () => {
  const [apiOnline, setApiOnline] = useState(null); // null = checking, true/false once known

  useEffect(() => {
    let cancelled = false;
    const checkHealth = () => {
      axios.get('http://localhost:8000/', { timeout: 3000 })
        .then(() => { if (!cancelled) setApiOnline(true); })
        .catch(() => { if (!cancelled) setApiOnline(false); });
    };
    checkHealth();
    const interval = setInterval(checkHealth, 15000);
    return () => { cancelled = true; clearInterval(interval); };
  }, []);

  const navItems = [
    { path: '/', name: 'Dashboard', icon: <LayoutDashboard size={20} /> },
    { path: '/scanner', name: 'Scanner', icon: <ScanSearch size={20} /> },
    { path: '/exploiter', name: 'Active Exploiter', icon: <Target size={20} /> },
    { path: '/defense', name: 'Defense Tester', icon: <ShieldAlert size={20} /> },
    { path: '/payloads', name: 'Payload Library', icon: <Library size={20} /> },
    { path: '/reports', name: 'Reports', icon: <FileText size={20} /> },
  ];

  return (
    <div className="w-64 bg-card border-r border-gray-800 flex flex-col h-full">
      <div className="p-6">
        <h1 className="text-2xl font-bold tracking-wider text-primary">SEDF</h1>
        <p className="text-xs text-info mt-1 uppercase tracking-widest">SSRF Framework</p>
      </div>

      <nav className="flex-1 mt-4">
        <ul className="space-y-1 px-4">
          {navItems.map((item) => (
            <li key={item.path}>
              <NavLink
                to={item.path}
                className={({ isActive }) =>
                  `relative flex items-center gap-3 px-4 py-3 rounded-lg transition-colors ${
                    isActive
                      ? 'bg-primary/10 text-primary'
                      : 'text-gray-400 hover:text-white hover:bg-gray-800/50'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-primary" />
                    )}
                    {item.icon}
                    <span className="font-medium">{item.name}</span>
                  </>
                )}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>

      <div className="p-4 border-t border-gray-800">
        <div className="flex items-center gap-2 px-2 py-1.5 mb-3 rounded-lg bg-[#0a0c10] border border-gray-800">
          <span className={`relative flex h-2 w-2 ${apiOnline ? '' : apiOnline === false ? '' : 'animate-pulse'}`}>
            {apiOnline && (
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-500 opacity-60" />
            )}
            <span
              className={`relative inline-flex rounded-full h-2 w-2 ${
                apiOnline === null ? 'bg-gray-600' : apiOnline ? 'bg-green-500' : 'bg-red-500'
              }`}
            />
          </span>
          <span className="text-[11px] text-gray-500 tracking-wide">
            {apiOnline === null ? 'Checking API...' : apiOnline ? 'API Connected' : 'API Offline'}
          </span>
        </div>
        <div className="text-xs text-center text-gray-500">
          <p>SEDF v1.0.0</p>
          <p>FYP UET Peshawar</p>
        </div>
      </div>
    </div>
  );
};

export default Sidebar;
