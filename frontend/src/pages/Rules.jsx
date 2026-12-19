import React, { useState, useEffect, useCallback } from 'react';
import API from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import MitreBadge from '../components/MitreBadge';
import { useAuth } from '../services/authContext';
import { ShieldCheck, RefreshCw, Search, AlertCircle, ChevronDown, ChevronRight } from 'lucide-react';

const TABS = [
  { key: 'all', label: 'All' },
  { key: 'builtin', label: 'Built-in' },
  { key: 'sigma', label: 'Sigma' },
  { key: 'skipped', label: 'Skipped' },
];

const fmt = (ts) => (ts ? String(ts).replace('T', ' ').slice(0, 19) : '');
const logsource = (ls) => (ls ? Object.entries(ls).map(([k, v]) => `${k}: ${v}`).join(', ') : '');

function RuleRow({ rule }) {
  const [open, setOpen] = useState(false);
  const isSigma = rule.engine === 'sigma';
  return (
    <div className="soc-card border border-transparent hover:border-slate-700">
      <button onClick={() => setOpen(!open)} className="w-full text-left p-4 flex items-center gap-3">
        {open ? <ChevronDown className="w-4 h-4 text-slate-500 shrink-0" /> : <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />}
        <span
          className={`px-1.5 py-0.5 rounded border text-[10px] font-bold font-mono shrink-0 ${
            isSigma ? 'border-violet-500/40 bg-violet-500/10 text-violet-300' : 'border-blue-500/40 bg-blue-500/10 text-blue-300'
          }`}
        >
          {isSigma ? 'SIGMA' : 'BUILT-IN'}
        </span>
        {isSigma && <SeverityBadge severity={rule.severity} />}
        <span className="text-sm font-semibold text-slate-100 flex-1 truncate">{rule.title}</span>
        <span className="text-[11px] text-slate-500 font-mono hidden md:inline">{rule.tactic}</span>
        <span
          className={`min-w-[3.5rem] text-right text-xs font-mono font-bold ${rule.alert_count ? 'text-amber-300' : 'text-slate-600'}`}
          title="Alerts raised by this rule"
        >
          {rule.alert_count} hit{rule.alert_count === 1 ? '' : 's'}
        </span>
      </button>
      {open && (
        <div className="px-11 pb-4 space-y-2 text-xs text-slate-400">
          {rule.description && <p className="text-slate-300 whitespace-pre-line">{rule.description}</p>}
          <div className="flex flex-wrap items-center gap-2">
            <MitreBadge techniqueId={rule.technique_id} tactic={rule.tactic} />
            <span className="font-mono text-slate-500">{rule.rule_id}</span>
          </div>
          {isSigma && (
            <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-1 font-mono">
              <dt className="text-slate-500">Author</dt><dd>{rule.author}</dd>
              <dt className="text-slate-500">Log source</dt><dd>{logsource(rule.logsource)}</dd>
              <dt className="text-slate-500">Status</dt><dd>{rule.status} / level {rule.level}</dd>
              <dt className="text-slate-500">File</dt><dd>{rule.path}</dd>
              {rule.falsepositives?.length > 0 && (<><dt className="text-slate-500">False positives</dt><dd>{rule.falsepositives.join('; ')}</dd></>)}
            </dl>
          )}
          {rule.last_fired && <p className="font-mono text-slate-500">Last fired: {fmt(rule.last_fired)}</p>}
        </div>
      )}
    </div>
  );
}

export default function Rules() {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [tab, setTab] = useState('all');
  const [search, setSearch] = useState('');
  const [reloading, setReloading] = useState(false);
  const [error, setError] = useState('');

  const fetchRules = useCallback(async () => {
    try {
      const res = await API.get('/rules');
      setData(res.data);
      setError('');
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not load detection rules.');
    }
  }, []);

  useEffect(() => { fetchRules(); }, [fetchRules]);

  const reload = async () => {
    setReloading(true);
    try {
      const res = await API.post('/rules/reload');
      setData(res.data);
      setError('');
    } catch (err) {
      setError(err.response?.data?.detail || 'Reload failed.');
    } finally {
      setReloading(false);
    }
  };

  const q = search.trim().toLowerCase();
  const matchesSearch = (r) =>
    !q || [r.title, r.tactic, r.technique_id, r.author, r.rule_id, r.path, r.reason]
      .some((v) => v && String(v).toLowerCase().includes(q));

  const rules = data
    ? [...(tab !== 'sigma' && tab !== 'skipped' ? data.builtin : []),
       ...(tab !== 'builtin' && tab !== 'skipped' ? data.sigma : [])].filter(matchesSearch)
    : [];
  const skipped = data && (tab === 'all' || tab === 'skipped') ? data.skipped.filter(matchesSearch) : [];
  const counts = data ? { all: data.builtin.length + data.sigma.length, builtin: data.builtin.length,
                          sigma: data.sigma.length, skipped: data.skipped.length } : {};

  return (
    <div className="p-6 space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-2xl font-extrabold text-slate-100 tracking-tight flex items-center gap-2">
            <ShieldCheck className="w-6 h-6 text-blue-400" /> Detection Rules
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Built-in detectors plus SigmaHQ community rules (Detection Rule License 1.1)
            {data && !data.sigma_enabled && <span className="text-amber-400"> | Sigma disabled (SIGMA_ENABLED=false)</span>}
          </p>
        </div>
        <div className="flex gap-2">
          {user?.role === 'Admin' && (
            <button
              onClick={reload}
              disabled={reloading}
              className="px-3 py-2 bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 rounded-lg border border-blue-500/40 text-xs font-mono font-semibold disabled:opacity-50"
              title="Re-read the Sigma rule directory"
            >
              {reloading ? 'Reloading...' : 'Reload Sigma rules'}
            </button>
          )}
          <button onClick={fetchRules} className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 text-sm font-mono">{error}</div>
      )}

      <div className="flex flex-col md:flex-row gap-3 md:items-center">
        <div className="flex gap-1 bg-slate-900/60 border border-slate-800 rounded-lg p-1">
          {TABS.map((t) => (
            <button
              key={t.key}
              onClick={() => setTab(t.key)}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold ${
                tab === t.key ? 'bg-blue-600/30 text-blue-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.label}{data ? ` (${counts[t.key]})` : ''}
            </button>
          ))}
        </div>
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title, tactic, technique, author or file..."
            className="w-full pl-9 pr-4 py-2 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-200 focus:outline-none focus:border-blue-500 font-mono"
          />
        </div>
      </div>

      {!data && !error && <div className="p-6 text-center text-slate-500 font-mono text-sm">Loading rules...</div>}

      <div className="space-y-2">
        {rules.map((r) => <RuleRow key={r.rule_id} rule={r} />)}
      </div>

      {skipped.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-bold text-slate-300 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-amber-400" /> Skipped Sigma rules
          </h3>
          <p className="text-xs text-slate-500 font-mono">
            These files use features or log sources this SIEM cannot evaluate faithfully, so they are not run.
          </p>
          {skipped.map((s) => (
            <div key={s.path} className="soc-card p-3 text-xs font-mono">
              <div className="text-slate-200 font-semibold">{s.title}</div>
              <div className="text-slate-500">{s.path}</div>
              <div className="text-amber-300 mt-1">{s.reason}</div>
            </div>
          ))}
        </div>
      )}

      {data && rules.length === 0 && skipped.length === 0 && (
        <div className="soc-card p-8 text-center text-slate-500 font-mono text-sm">No rules match.</div>
      )}
    </div>
  );
}
