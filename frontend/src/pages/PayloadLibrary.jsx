import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import { Copy, CheckCircle, Search, Play } from 'lucide-react';

const badgeStyle = (label) => {
  const key = label.toUpperCase();
  if (key === 'CLOUD') return 'bg-red-500/15 text-red-400 border-red-500/25';
  if (key === 'BYPASS') return 'bg-amber-500/15 text-amber-400 border-amber-500/25';
  if (key === 'ENCODED') return 'bg-orange-500/15 text-orange-400 border-orange-500/25';
  if (key === 'GOPHER') return 'bg-cyan-500/15 text-cyan-400 border-cyan-500/25';
  if (key === 'FILE') return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25';
  return 'bg-blue-500/15 text-blue-400 border-blue-500/25';
};

const PayloadLibrary = () => {
  const navigate = useNavigate();
  const [categories, setCategories] = useState([]);
  const [payloads, setPayloads] = useState([]);
  const [activeTab, setActiveTab] = useState('all');
  const [copiedId, setCopiedId] = useState(null);
  const [search, setSearch] = useState('');
  const searchRef = useRef(null);

  useEffect(() => {
    axios.get('http://localhost:8000/payloads/').then((res) => {
      setCategories(res.data.categories || []);
      fetchPayloads('all');
    }).catch(console.error);
  }, []);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const fetchPayloads = (category) => {
    setActiveTab(category);
    setCopiedId(null);
    axios.get(`http://localhost:8000/payloads/${category}`).then((res) => {
      setPayloads(res.data || []);
    }).catch(console.error);
  };

  const copyToClipboard = (text, id) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const filteredPayloads = payloads.filter((p) => p.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Payload Library</h1>
          <p className="text-sm text-slate-400 mt-1">
            Browse and copy from SEDF&apos;s built-in SSRF payload collection.
          </p>
        </div>
        <button
          onClick={() => navigate('/scanner')}
          className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 transition-colors shadow-[0_1px_12px_rgba(37,99,235,0.35)] self-start sm:self-auto"
        >
          <Play size={14} />
          Test in Scanner
        </button>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col lg:flex-row gap-3 items-stretch lg:items-center justify-between">
        <div className="flex flex-wrap gap-1.5 bg-[#0D1017] p-1.5 rounded-xl border border-white/[0.08]">
          {categories.map((cat) => (
            <button
              key={cat}
              onClick={() => fetchPayloads(cat)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === cat
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]'
              }`}
            >
              {cat.charAt(0).toUpperCase() + cat.slice(1)}
              {activeTab === cat && payloads.length > 0 ? ` (${payloads.length})` : ''}
            </button>
          ))}
        </div>

        <div className="relative flex items-center w-full lg:w-72">
          <Search size={15} className="absolute left-3 text-slate-500 pointer-events-none" />
          <input
            ref={searchRef}
            type="text"
            placeholder="Search payloads..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-[#0D1017] border border-white/[0.08] rounded-xl pl-9 pr-12 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500 transition-colors"
          />
          <kbd className="absolute right-2.5 px-1.5 py-0.5 text-[10px] font-mono text-slate-400 bg-white/[0.05] border border-white/[0.08] rounded">
            ⌘K
          </kbd>
        </div>
      </div>

      {/* Payload Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {filteredPayloads.map((payload, idx) => {
          const tag = activeTab === 'all' ? 'MIXED' : activeTab.toUpperCase();
          return (
            <div
              key={idx}
              className="bg-card p-4 rounded-xl border border-white/[0.08] flex flex-col justify-between group hover:border-white/[0.16] transition-colors"
            >
              <div className="flex justify-between items-center mb-3">
                <span className={`px-2 py-0.5 rounded-md text-[10px] font-semibold tracking-wider border ${badgeStyle(tag)}`}>
                  {tag}
                </span>
                <button
                  onClick={() => copyToClipboard(payload, idx)}
                  className="text-slate-400 hover:text-white p-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.06] transition-colors"
                  title="Copy to clipboard"
                >
                  {copiedId === idx ? <CheckCircle size={14} className="text-emerald-400" /> : <Copy size={14} />}
                </button>
              </div>

              <div className="bg-[#0A0D14] px-3 py-2.5 rounded-lg border border-white/[0.06] overflow-x-auto terminal-scroll">
                <code className="text-xs font-mono text-blue-300 whitespace-nowrap">{payload}</code>
              </div>
            </div>
          );
        })}
      </div>

      {filteredPayloads.length === 0 && (
        <div className="text-center py-12 bg-card rounded-xl border border-white/[0.08]">
          <p className="text-sm text-slate-400">No payloads found matching your search.</p>
        </div>
      )}
    </div>
  );
};

export default PayloadLibrary;
