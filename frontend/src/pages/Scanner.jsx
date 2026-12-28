import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import LiveTerminal from '../components/LiveTerminal';
import { Play, Download, StopCircle, Zap, History } from 'lucide-react';

const SeverityBadge = ({ severity }) => {
  const colors = {
    CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/30',
    HIGH: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    MEDIUM: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    LOW: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
    INFO: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  };

  return (
    <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${colors[severity.toUpperCase()] || colors.INFO}`}>
      {severity.toUpperCase()}
    </span>
  );
};

const formatElapsed = (ms) => {
  const totalSeconds = Math.floor(ms / 1000);
  const mins = String(Math.floor(totalSeconds / 60)).padStart(2, '0');
  const secs = String(totalSeconds % 60).padStart(2, '0');
  const tenths = Math.floor((ms % 1000) / 100);
  return `${mins}:${secs}.${tenths}s`;
};

const Scanner = () => {
  const [targetUrl, setTargetUrl] = useState(() => sessionStorage.getItem('scannerUrl') || 'http://localhost:5000/api/preview/link?url=FUZZ');
  const [method, setMethod] = useState(() => sessionStorage.getItem('scannerMethod') || 'GET');
  const [postData, setPostData] = useState(() => sessionStorage.getItem('scannerPostData') || '');
  const [scanMode, setScanMode] = useState(() => sessionStorage.getItem('scannerMode') || 'basic');
  const [logs, setLogs] = useState(() => JSON.parse(sessionStorage.getItem('scannerLogs')) || []);
  const [vulns, setVulns] = useState(() => JSON.parse(sessionStorage.getItem('scannerVulns')) || []);
  const [status, setStatus] = useState(() => sessionStorage.getItem('scannerStatus') || 'idle');
  const [elapsedMs, setElapsedMs] = useState(0);

  useEffect(() => {
    sessionStorage.setItem('scannerUrl', targetUrl);
    sessionStorage.setItem('scannerMethod', method);
    sessionStorage.setItem('scannerPostData', postData);
    sessionStorage.setItem('scannerMode', scanMode);
    sessionStorage.setItem('scannerLogs', JSON.stringify(logs));
    sessionStorage.setItem('scannerVulns', JSON.stringify(vulns));
    sessionStorage.setItem('scannerStatus', status);
  }, [targetUrl, method, postData, scanMode, logs, vulns, status]);

  const [scanId, setScanId] = useState(null);
  const wsRef = useRef(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (status !== 'running') return;
    const start = Date.now();
    setElapsedMs(0);
    const timer = setInterval(() => {
      setElapsedMs(Date.now() - start);
    }, 100);
    return () => clearInterval(timer);
  }, [status]);

  useEffect(() => {
    return () => {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, []);

  const exploitVuln = (vuln) => {
    const exploitUrl = targetUrl.includes('FUZZ')
      ? targetUrl.replace('FUZZ', encodeURIComponent(vuln.payload))
      : vuln.url;

    sessionStorage.setItem('exploitUrl', exploitUrl);
    sessionStorage.setItem('exploitMethod', method);
    sessionStorage.setItem('exploitPostData', method === 'POST' ? postData : '');

    navigate('/exploiter');
  };

  const startScan = async () => {
    try {
      setStatus('running');
      setLogs([]);
      setVulns([]);

      const res = await axios.post('http://localhost:8000/scan/', {
        target_url: targetUrl,
        scan_mode: scanMode,
        timeout: 10,
        enable_blind_ssrf: scanMode === 'full',
        enable_port_scan: false,
        method: method,
        data: method === 'POST' ? postData : null,
        headers: method === 'POST' ? '{"Content-Type": "application/x-www-form-urlencoded"}' : null,
      });

      const id = res.data.scan_id;
      setScanId(id);

      const socket = new WebSocket(`ws://localhost:8000/scan/ws/${id}`);
      wsRef.current = socket;

      socket.onmessage = (event) => {
        const data = JSON.parse(event.data);
        setLogs((prev) => [...prev, data]);

        if (data.type === 'result') {
          setVulns((prev) => [...prev, data.data]);
        } else if (data.type === 'done') {
          setStatus('complete');
          socket.close();
        } else if (data.type === 'error') {
          setStatus('error');
          socket.close();
        }
      };

      socket.onerror = () => {
        setStatus('error');
        setLogs((prev) => [...prev, { type: 'error', message: 'WebSocket connection error' }]);
      };
    } catch (err) {
      setStatus('error');
      setLogs([{ type: 'error', message: err.message }]);
    }
  };

  const stopScan = () => {
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    setStatus('complete');
  };

  const downloadJSON = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(vulns, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute('href', dataStr);
    downloadAnchorNode.setAttribute('download', 'scan_results.json');
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
  };

  const hasFuzz = targetUrl.includes('FUZZ') || (method !== 'GET' && postData.includes('FUZZ'));

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Active Scanner</h1>
          <p className="text-sm text-slate-400 mt-1">Discover and analyze SSRF vulnerabilities in real-time.</p>
        </div>
        <button
          onClick={() => navigate('/reports')}
          className="bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-slate-200 px-3.5 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 transition-colors self-start sm:self-auto"
        >
          <History size={15} className="text-slate-400" />
          View Reports
        </button>
      </div>

      {/* Scan Configuration Card */}
      <div className="bg-card p-5 rounded-xl border border-white/[0.08] space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Scan Configuration</h2>
          <span
            className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono border ${
              hasFuzz
                ? 'bg-blue-500/10 text-blue-400 border-blue-500/25'
                : 'bg-amber-500/10 text-amber-400 border-amber-500/25'
            }`}
          >
            {hasFuzz ? 'FUZZ parameter active' : 'Add FUZZ marker to target'}
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
          {/* Target URL */}
          <div className="lg:col-span-6">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Target URL</label>
            <div className="relative flex items-center">
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="w-full bg-[#0A0D14] border border-white/[0.09] rounded-lg pl-3.5 pr-16 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-blue-500 transition-colors"
                placeholder="http://target/?url=FUZZ"
              />
              {targetUrl.includes('FUZZ') && (
                <span className="absolute right-2 px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-blue-500/15 text-blue-400 border border-blue-500/30">
                  FUZZ
                </span>
              )}
            </div>
          </div>

          {/* HTTP Method Segmented Selector */}
          <div className="lg:col-span-2">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">HTTP Method</label>
            <div className="grid grid-cols-2 p-1 rounded-lg bg-[#0A0D14] border border-white/[0.09]">
              {['GET', 'POST'].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMethod(m)}
                  className={`py-1 rounded-md text-xs font-semibold transition-colors ${
                    method === m
                      ? 'bg-blue-600 text-white shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          {/* Scan Mode */}
          <div className="lg:col-span-2">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Scan Mode</label>
            <select
              value={scanMode}
              onChange={(e) => setScanMode(e.target.value)}
              className="w-full bg-[#0A0D14] border border-white/[0.09] rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-blue-500 transition-colors"
            >
              <option value="basic">Basic (Default payloads)</option>
              <option value="full">Full (All payloads)</option>
            </select>
          </div>

          {/* Start / Stop Button */}
          <div className="lg:col-span-2">
            {status === 'running' ? (
              <button
                onClick={stopScan}
                className="w-full bg-red-500/15 hover:bg-red-500/25 text-red-400 border border-red-500/35 flex items-center justify-center gap-2 py-2 px-4 rounded-lg text-sm font-medium transition-colors"
              >
                <StopCircle size={16} /> Stop Scan
              </button>
            ) : (
              <button
                onClick={startScan}
                disabled={!hasFuzz}
                className="w-full bg-blue-600 hover:bg-blue-500 disabled:bg-white/[0.05] disabled:text-slate-500 text-white flex items-center justify-center gap-2 py-2 px-4 rounded-lg text-sm font-medium transition-colors shadow-[0_1px_12px_rgba(37,99,235,0.3)] disabled:shadow-none"
              >
                <Play size={15} /> Start Scan
              </button>
            )}
          </div>
        </div>

        {method !== 'GET' && (
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              POST Data <span className="text-slate-500">(include FUZZ marker)</span>
            </label>
            <textarea
              value={postData}
              onChange={(e) => setPostData(e.target.value)}
              className="w-full bg-[#0A0D14] border border-white/[0.09] rounded-lg px-3.5 py-2 text-slate-100 focus:outline-none focus:border-blue-500 font-mono text-xs"
              placeholder="target_endpoint=FUZZ"
              rows={2}
            />
          </div>
        )}
      </div>

      {/* Live Terminal */}
      <LiveTerminal
        logs={logs}
        status={status}
        elapsed={formatElapsed(elapsedMs)}
        onClear={() => setLogs([])}
      />

      {/* Findings Table */}
      {vulns.length > 0 && (
        <div className="bg-card rounded-xl border border-white/[0.08] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-white/[0.07] flex justify-between items-center bg-[#0D1017]">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2.5">
              <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
              Vulnerabilities Found ({vulns.length})
            </h3>
            <button
              onClick={downloadJSON}
              className="text-xs font-medium flex items-center gap-1.5 text-slate-300 hover:text-white bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] px-3 py-1.5 rounded-lg transition-colors"
            >
              <Download size={14} /> Export JSON
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#0A0D14] text-slate-400 border-b border-white/[0.07] text-xs">
                <tr>
                  <th className="px-5 py-3 font-medium">Severity</th>
                  <th className="px-5 py-3 font-medium">Payload</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium">Evidence</th>
                  <th className="px-5 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {vulns.map((v, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-5 py-3.5"><SeverityBadge severity={v.severity} /></td>
                    <td className="px-5 py-3.5 font-mono text-xs text-blue-400 max-w-xs truncate" title={v.payload}>
                      {v.payload}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-300 tabular-nums">{v.response_code}</td>
                    <td className="px-5 py-3.5 text-xs text-slate-300 max-w-xs truncate" title={v.evidence}>
                      {v.evidence}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <button
                        onClick={() => exploitVuln(v)}
                        className="bg-red-500/15 hover:bg-red-500/25 text-red-400 border border-red-500/30 px-3 py-1 rounded-md text-xs font-semibold transition-colors inline-flex items-center gap-1.5"
                        title={`Exploit with payload: ${v.payload}`}
                      >
                        <Zap size={12} className="fill-current" /> Exploit
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default Scanner;
