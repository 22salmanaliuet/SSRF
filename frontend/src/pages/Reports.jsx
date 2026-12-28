import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { Download, Trash2, FileJson, Search } from 'lucide-react';

const Reports = () => {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');

  useEffect(() => {
    fetchReports();
  }, []);

  const fetchReports = async () => {
    try {
      const res = await axios.get('http://localhost:8000/reports');
      setReports(res.data || []);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const deleteReport = async (id) => {
    if (!confirm('Are you sure you want to delete this report?')) return;
    try {
      await axios.delete(`http://localhost:8000/reports/${id}`);
      fetchReports();
    } catch (err) {
      alert('Failed to delete report');
    }
  };

  const downloadReport = (id) => {
    window.open(`http://localhost:8000/reports/${id}/export?format=json`, '_blank');
  };

  const filtered = reports.filter((r) =>
    (r.name || '').toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Scan Reports</h1>
          <p className="text-sm text-slate-400 mt-1">
            View, inspect, and export historical scan results and vulnerability data.
          </p>
        </div>

        <div className="relative flex items-center w-full sm:w-64">
          <Search size={15} className="absolute left-3 text-slate-500 pointer-events-none" />
          <input
            type="text"
            placeholder="Filter reports..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full bg-[#0D1017] border border-white/[0.08] rounded-xl pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500 transition-colors"
          />
        </div>
      </div>

      {/* Reports Table */}
      <div className="bg-card rounded-xl border border-white/[0.08] overflow-hidden">
        {loading ? (
          <div className="p-12 text-center text-sm text-slate-400">Loading reports...</div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-24 text-slate-500">
            <FileJson size={40} className="mb-3 opacity-50" />
            <p className="text-sm text-slate-300 font-medium">No reports found</p>
            <p className="text-xs text-slate-500 mt-1">Run a scan to generate a report.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-[#0D1017] text-slate-400 border-b border-white/[0.07] text-xs">
                <tr>
                  <th className="px-6 py-3.5 font-medium">Report File</th>
                  <th className="px-6 py-3.5 font-medium">Findings</th>
                  <th className="px-6 py-3.5 font-medium">Format</th>
                  <th className="px-6 py-3.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {filtered.map((r, i) => {
                  const sev = r.severities || {};
                  return (
                    <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                      <td className="px-6 py-4">
                        <button
                          onClick={() => downloadReport(r.id)}
                          className="font-mono text-xs font-medium text-slate-200 hover:text-blue-400 flex items-center gap-2.5 transition-colors"
                        >
                          <FileJson size={16} className="text-blue-400 shrink-0" />
                          <span>{r.name}</span>
                        </button>
                      </td>
                      <td className="px-6 py-4">
                        <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
                          {sev.CRITICAL > 0 && (
                            <span className="inline-flex items-center gap-1.5 text-red-400">
                              <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
                              {sev.CRITICAL}
                            </span>
                          )}
                          {sev.HIGH > 0 && (
                            <span className="inline-flex items-center gap-1.5 text-orange-400">
                              <span className="w-1.5 h-1.5 rounded-full bg-orange-500" />
                              {sev.HIGH}
                            </span>
                          )}
                          {sev.MEDIUM > 0 && (
                            <span className="inline-flex items-center gap-1.5 text-amber-400">
                              <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                              {sev.MEDIUM}
                            </span>
                          )}
                          {sev.LOW > 0 && (
                            <span className="inline-flex items-center gap-1.5 text-cyan-400">
                              <span className="w-1.5 h-1.5 rounded-full bg-cyan-500" />
                              {sev.LOW}
                            </span>
                          )}
                          {!sev.CRITICAL && !sev.HIGH && !sev.MEDIUM && !sev.LOW && (
                            <span className="text-slate-500">{r.total_findings ?? 0} total</span>
                          )}
                        </div>
                      </td>
                      <td className="px-6 py-4">
                        <span className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.08] text-[11px] font-mono text-slate-300">
                          JSON
                        </span>
                      </td>
                      <td className="px-6 py-4">
                        <div className="flex justify-end gap-2">
                          <button
                            onClick={() => downloadReport(r.id)}
                            className="p-2 text-slate-400 hover:text-white bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.06] rounded-lg transition-colors"
                            title="Download JSON"
                          >
                            <Download size={15} />
                          </button>
                          <button
                            onClick={() => deleteReport(r.id)}
                            className="p-2 text-slate-400 hover:text-red-400 bg-white/[0.03] hover:bg-red-500/10 border border-white/[0.06] hover:border-red-500/25 rounded-lg transition-colors"
                            title="Delete Report"
                          >
                            <Trash2 size={15} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Reports;
