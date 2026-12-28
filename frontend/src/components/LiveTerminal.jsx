import React, { useEffect, useRef, useState } from 'react';
import { Terminal, Trash2, Copy, CheckCircle } from 'lucide-react';

const LiveTerminal = ({ logs, status = 'idle', elapsed = '00:00.0s', onClear }) => {
  const scrollRef = useRef(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs]);

  const getColorClass = (line) => {
    if (line.includes('[VULN]')) return 'text-emerald-400 font-semibold';
    if (line.includes('error') || line.includes('Error') || line.includes('[!]')) return 'text-red-400';
    if (line.includes('Testing') || line.includes('Scanning')) return 'text-amber-400';
    return 'text-slate-300';
  };

  const handleCopy = () => {
    if (logs.length === 0) return;
    navigator.clipboard.writeText(logs.map((l) => l.message).join('\n'));
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const statusMeta = {
    idle: { dot: 'bg-emerald-400', label: 'WebSocket Ready' },
    running: { dot: 'bg-blue-400 animate-pulse', label: 'Streaming Live' },
    complete: { dot: 'bg-emerald-400', label: 'Scan Complete' },
    error: { dot: 'bg-red-500', label: 'Connection Error' },
  }[status] || { dot: 'bg-emerald-400', label: 'WebSocket Ready' };

  return (
    <div className="bg-[#06080C] border border-white/[0.08] rounded-xl overflow-hidden shadow-[0_10px_28px_-14px_rgba(0,0,0,0.75)]">
      {/* Terminal Toolbar */}
      <div className="bg-[#0D1017] border-b border-white/[0.07] px-4 py-2.5 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <span className={`w-2 h-2 rounded-full ${statusMeta.dot}`} />
            <span className="text-xs font-medium text-slate-200">{statusMeta.label}</span>
          </div>
          <span className="text-slate-700">|</span>
          <span className="font-mono text-xs text-slate-400 tabular-nums">{elapsed}</span>
        </div>

        <div className="flex items-center gap-2">
          {onClear && (
            <button
              type="button"
              onClick={onClear}
              disabled={logs.length === 0}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium text-slate-300 bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] disabled:opacity-40 disabled:pointer-events-none transition-colors"
            >
              <Trash2 size={13} />
              Clear
            </button>
          )}
          <button
            type="button"
            onClick={handleCopy}
            disabled={logs.length === 0}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium text-slate-300 bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] disabled:opacity-40 disabled:pointer-events-none transition-colors"
          >
            {copied ? <CheckCircle size={13} className="text-emerald-400" /> : <Copy size={13} />}
            {copied ? 'Copied' : 'Copy Logs'}
          </button>
        </div>
      </div>

      {/* Log Output */}
      <div
        ref={scrollRef}
        className="p-4 h-96 overflow-y-auto overflow-x-hidden terminal-scroll font-mono text-[13px] leading-relaxed"
      >
        {logs.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-500 select-none gap-2.5">
            <div className="w-10 h-10 rounded-lg bg-white/[0.03] border border-white/[0.06] flex items-center justify-center text-slate-400">
              <Terminal size={18} />
            </div>
            <p className="text-xs font-mono tracking-wide">Waiting for scan to start...</p>
          </div>
        ) : (
          logs.map((log, i) => (
            <div key={i} className={`whitespace-pre-wrap break-all mb-1 ${getColorClass(log.message)}`}>
              {log.message}
            </div>
          ))
        )}
      </div>
    </div>
  );
};

export default LiveTerminal;
