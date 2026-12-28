import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
  LabelList,
  Cell,
} from 'recharts';
import { Activity, Bug, AlertTriangle, BookOpen, Plus, ChevronRight } from 'lucide-react';
import axios from 'axios';

const StatCard = ({ title, value, icon, iconClass }) => (
  <div className="group bg-card p-5 rounded-xl border border-white/[0.08] flex items-start justify-between hover:border-white/[0.15] hover:-translate-y-0.5 transition-all duration-200">
    <div>
      <p className="text-slate-400 text-xs font-medium tracking-wide">{title}</p>
      <h3 className="text-3xl font-bold tabular-nums text-white mt-2.5">{value}</h3>
    </div>
    <div className={`w-10 h-10 rounded-lg border flex items-center justify-center transition-transform duration-200 group-hover:scale-105 ${iconClass}`}>
      {icon}
    </div>
  </div>
);

const Dashboard = () => {
  const navigate = useNavigate();
  const [reports, setReports] = useState([]);
  const [payloadCount, setPayloadCount] = useState(0);
  const [vulnCount, setVulnCount] = useState(0);
  const [criticalCount, setCriticalCount] = useState(0);

  const [chartData, setChartData] = useState([
    { name: 'Critical', value: 0, fill: '#EF4444' },
    { name: 'High', value: 0, fill: '#F97316' },
    { name: 'Medium', value: 0, fill: '#F59E0B' },
    { name: 'Low', value: 0, fill: '#06B6D4' },
  ]);

  useEffect(() => {
    axios.get('http://localhost:8000/reports/').then((res) => {
      const data = res.data || [];
      setReports(data);

      let totalVulns = 0;
      const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

      data.forEach((report) => {
        if (report.total_findings) {
          totalVulns += report.total_findings;
        }
        if (report.severities) {
          sevCounts.CRITICAL += report.severities.CRITICAL || 0;
          sevCounts.HIGH += report.severities.HIGH || 0;
          sevCounts.MEDIUM += report.severities.MEDIUM || 0;
          sevCounts.LOW += report.severities.LOW || 0;
        }
      });
      setVulnCount(totalVulns);
      setCriticalCount(sevCounts.CRITICAL + sevCounts.HIGH);
      setChartData([
        { name: 'Critical', value: sevCounts.CRITICAL, fill: '#EF4444' },
        { name: 'High', value: sevCounts.HIGH, fill: '#F97316' },
        { name: 'Medium', value: sevCounts.MEDIUM, fill: '#F59E0B' },
        { name: 'Low', value: sevCounts.LOW, fill: '#06B6D4' },
      ]);
    }).catch(console.error);

    axios.get('http://localhost:8000/payloads/').then((res) => {
      if (res.data && res.data.count) setPayloadCount(res.data.count);
    }).catch(console.error);
  }, []);

  const severityPills = [
    { label: 'Critical', dot: 'bg-red-500', pill: 'border-red-500/25 bg-red-500/10 text-red-400' },
    { label: 'High', dot: 'bg-orange-500', pill: 'border-orange-500/25 bg-orange-500/10 text-orange-400' },
    { label: 'Medium', dot: 'bg-amber-500', pill: 'border-amber-500/25 bg-amber-500/10 text-amber-400' },
    { label: 'Low', dot: 'bg-cyan-500', pill: 'border-cyan-500/25 bg-cyan-500/10 text-cyan-400' },
  ];

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Dashboard</h1>
          <p className="text-sm text-slate-400 mt-1">SEDF Overview &amp; Statistics</p>
        </div>
        <button
          onClick={() => navigate('/scanner')}
          className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 transition-colors shadow-[0_1px_12px_rgba(37,99,235,0.35)] self-start sm:self-auto"
        >
          <Plus size={16} />
          New Scan
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <StatCard
          title="Total Scans"
          value={reports.length}
          icon={<Activity size={18} />}
          iconClass="bg-blue-500/10 text-blue-400 border-blue-500/20"
        />
        <StatCard
          title="Vulnerabilities Found"
          value={vulnCount}
          icon={<Bug size={18} />}
          iconClass="bg-red-500/10 text-red-400 border-red-500/20"
        />
        <StatCard
          title="Active Payloads"
          value={payloadCount}
          icon={<BookOpen size={18} />}
          iconClass="bg-cyan-500/10 text-cyan-400 border-cyan-500/20"
        />
        <StatCard
          title="Critical / High Findings"
          value={criticalCount}
          icon={<AlertTriangle size={18} />}
          iconClass="bg-orange-500/10 text-orange-400 border-orange-500/20"
        />
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Severity Bar Chart */}
        <div className="bg-card p-6 rounded-xl border border-white/[0.08] lg:col-span-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
            <div>
              <h3 className="text-base font-semibold text-white">Vulnerabilities by Severity</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Distribution across <span className="tabular-nums text-slate-300 font-medium">{vulnCount}</span> confirmed SSRF findings
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {severityPills.map((s) => (
                <span
                  key={s.label}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${s.pill}`}
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${s.dot}`} />
                  {s.label}
                </span>
              ))}
            </div>
          </div>

          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 20, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="4 4" vertical={false} stroke="rgba(255,255,255,0.06)" />
                <XAxis
                  dataKey="name"
                  stroke="#64748B"
                  tick={{ fill: '#94A3B8', fontSize: 12 }}
                  axisLine={{ stroke: 'rgba(255,255,255,0.08)' }}
                  tickLine={false}
                />
                <YAxis
                  stroke="#64748B"
                  tick={{ fill: '#64748B', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(255,255,255,0.03)' }}
                  contentStyle={{
                    backgroundColor: '#0D1017',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                  itemStyle={{ color: '#F8FAFC' }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={64}>
                  {chartData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.fill} />
                  ))}
                  <LabelList dataKey="value" position="top" fill="#E2E8F0" fontSize={12} fontWeight={600} />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Recent Activity */}
        <div className="bg-card p-6 rounded-xl border border-white/[0.08] flex flex-col">
          <div className="flex items-start justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-white">Recent Activity</h3>
              <p className="text-xs text-slate-400 mt-0.5">Latest completed scan reports</p>
            </div>
            <button
              onClick={() => navigate('/reports')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors"
            >
              View all
            </button>
          </div>

          <div className="space-y-2.5 flex-1">
            {reports.slice(0, 5).map((r, i) => (
              <button
                key={i}
                onClick={() => navigate('/reports')}
                className="w-full text-left flex items-center justify-between gap-3 p-3 rounded-lg bg-[#0A0D14] hover:bg-white/[0.04] border border-white/[0.06] hover:border-white/[0.12] transition-colors group"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" />
                  <div className="min-w-0">
                    <p className="text-xs font-mono font-medium text-slate-200 truncate">{r.name}</p>
                    <p className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                      {r.total_findings ?? 0} findings
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                    Completed
                  </span>
                  <ChevronRight size={14} className="text-slate-600 group-hover:text-slate-300 transition-colors" />
                </div>
              </button>
            ))}
            {reports.length === 0 && (
              <p className="text-slate-500 text-sm text-center py-12">No recent scans.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
