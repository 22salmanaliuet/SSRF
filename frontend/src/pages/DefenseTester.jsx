import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import { ShieldCheck, ArrowRight, ShieldAlert, Check, Code2 } from 'lucide-react';

const DEFENSE_OPTIONS = [
  {
    key: 'allowlist',
    label: 'URL Allowlist Validation',
    desc: 'Restrict outbound requests to approved hostnames.',
  },
  {
    key: 'blockPrivate',
    label: 'Block Private IP Ranges',
    desc: 'Deny RFC1918, loopback, and link-local CIDRs.',
  },
  {
    key: 'noRedirects',
    label: 'Disable HTTP Redirects',
    desc: 'Prevent 301/302 redirect chains to internal targets.',
  },
  {
    key: 'sanitizeHeaders',
    label: 'Header Sanitization',
    desc: 'Strip Host and X-Forwarded-For header overrides.',
  },
  {
    key: 'dnsRebind',
    label: 'DNS Rebinding Protection',
    desc: 'Pin resolved IP addresses and enforce short TTL checks.',
  },
];

const DefenseTester = () => {
  const navigate = useNavigate();
  const [targetUrl, setTargetUrl] = useState('http://localhost:5000/safe-fetch?url=FUZZ');
  const [defenses, setDefenses] = useState({
    allowlist: true,
    blockPrivate: true,
    noRedirects: false,
    sanitizeHeaders: false,
    dnsRebind: true,
  });

  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);

  const toggleDefense = (key) => {
    setDefenses((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const runTest = async () => {
    setLoading(true);
    try {
      const activeDefenses = Object.entries(defenses)
        .filter(([_, isActive]) => isActive)
        .map(([key]) => key);

      const res = await axios.post('http://localhost:8000/defense/test', {
        target_url: targetUrl,
        defenses: activeDefenses,
      });

      setResults(res.data.results);
    } catch (err) {
      console.error(err);
      alert('Failed to run defense test');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Defense Tester</h1>
          <p className="text-sm text-slate-400 mt-1">
            Evaluate SSRF mitigations against protected endpoints.
          </p>
        </div>
        <button
          onClick={() => navigate('/payloads')}
          className="bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-slate-200 px-3.5 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 transition-colors self-start sm:self-auto"
        >
          <Code2 size={15} className="text-slate-400" />
          Browse Payloads
        </button>
      </div>

      {/* 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Test Configuration */}
        <div className="lg:col-span-5 bg-card p-6 rounded-xl border border-white/[0.08] flex flex-col justify-between space-y-5">
          <div className="space-y-5">
            <div>
              <h3 className="text-base font-semibold text-white">Test Configuration</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Configure protected endpoint and lab mitigation rules
              </p>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Target URL</label>
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="w-full bg-[#0A0D14] border border-white/[0.09] rounded-lg px-3.5 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-blue-500 transition-colors"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-2.5">
                Simulated Defenses (Lab Mode)
              </label>
              <div className="rounded-xl border border-white/[0.08] bg-[#0A0D14] divide-y divide-white/[0.06] overflow-hidden">
                {DEFENSE_OPTIONS.map((item) => {
                  const checked = defenses[item.key];
                  return (
                    <label
                      key={item.key}
                      onClick={() => toggleDefense(item.key)}
                      className="flex items-center justify-between gap-3 px-4 py-3 cursor-pointer hover:bg-white/[0.02] transition-colors select-none"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-slate-200">{item.label}</p>
                        <p className="text-[11px] text-slate-500 mt-0.5 leading-snug">{item.desc}</p>
                      </div>
                      <div
                        className={`w-4 h-4 rounded flex items-center justify-center shrink-0 transition-colors border ${
                          checked
                            ? 'bg-blue-600 border-blue-500 text-white'
                            : 'bg-transparent border-slate-600'
                        }`}
                      >
                        {checked && <Check size={11} strokeWidth={3} />}
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>

          <button
            onClick={runTest}
            disabled={loading}
            className="w-full bg-blue-600 hover:bg-blue-500 disabled:bg-white/[0.05] disabled:text-slate-500 text-white flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-medium transition-colors shadow-[0_1px_12px_rgba(37,99,235,0.3)]"
          >
            {loading ? 'Running Analysis...' : 'Run Defense Analysis'}
            <ArrowRight size={16} />
          </button>
        </div>

        {/* Right: Analysis Results */}
        <div className="lg:col-span-7 bg-card rounded-xl border border-white/[0.08] flex flex-col overflow-hidden">
          <div className="px-6 py-4 border-b border-white/[0.07] bg-[#0D1017] flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-white">Analysis Results</h3>
              <p className="text-xs text-slate-400 mt-0.5">Mitigation effectiveness and bypass telemetry</p>
            </div>
            {results && (
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                  results.length > 0
                    ? 'bg-amber-500/15 text-amber-400 border-amber-500/30'
                    : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                }`}
              >
                {results.length > 0 ? `${results.length} Bypass(es)` : '0 Bypasses'}
              </span>
            )}
          </div>

          <div className="p-6 flex-1 bg-[#090B10]/60 flex flex-col">
            {results ? (
              results.length > 0 ? (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-amber-400 text-sm font-medium mb-2">
                    <ShieldAlert size={16} />
                    Bypasses detected despite active defenses
                  </div>
                  {results.map((r, i) => (
                    <div key={i} className="p-4 rounded-xl bg-[#11141D] border border-white/[0.08]">
                      <div className="flex justify-between items-start gap-3 mb-2">
                        <code className="text-blue-400 text-xs font-mono break-all">{r.payload}</code>
                        <span className="px-2 py-0.5 bg-red-500/15 text-red-400 border border-red-500/30 text-[10px] font-semibold rounded-full shrink-0">
                          BYPASSED
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{r.evidence}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-12">
                  <div className="w-14 h-14 rounded-2xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center mb-4">
                    <ShieldCheck size={28} className="text-emerald-400" />
                  </div>
                  <h4 className="text-lg font-semibold text-emerald-400">Fully Protected</h4>
                  <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                    The selected mitigations successfully blocked all tested SSRF payloads.
                  </p>
                </div>
              )
            ) : (
              <div className="flex-1 flex flex-col items-center justify-center text-center py-16">
                <div className="w-12 h-12 rounded-2xl bg-blue-500/10 border border-blue-500/25 flex items-center justify-center text-blue-400 mb-4">
                  <ShieldCheck size={22} />
                </div>
                <h4 className="text-base font-semibold text-white">Configure and run a test to see results</h4>
                <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                  SEDF will probe the target with built-in SSRF vectors and report which defenses held or were bypassed.
                </p>
                <div className="flex flex-wrap justify-center gap-2 mt-5">
                  {['Bypass Rate', 'Blocked Payloads', 'Mitigation Score'].map((chip) => (
                    <span
                      key={chip}
                      className="px-3 py-1 rounded-full text-[11px] font-medium bg-white/[0.04] border border-white/[0.08] text-slate-400"
                    >
                      {chip}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default DefenseTester;
