import React, { useState, useEffect, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import API from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import MitreBadge from '../components/MitreBadge';
import RuleSourceBadge from '../components/RuleSourceBadge';
import ThreatIntelModal from '../components/ThreatIntelModal';
import { Layers, Search, RefreshCw, Clock, User, Globe, CheckCircle, ShieldOff, Eye, RotateCcw } from 'lucide-react';

const FILTERS = [
  { key: 'ACTIVE', label: 'Active' },
  { key: '', label: 'All' },
  { key: 'RESOLVED', label: 'Resolved' },
  { key: 'FALSE_POSITIVE', label: 'False positive' },
];

const STATUS_STYLE = {
  OPEN: 'text-red-400 border-red-500/40 bg-red-500/10',
  INVESTIGATING: 'text-amber-400 border-amber-500/40 bg-amber-500/10',
  RESOLVED: 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10',
  FALSE_POSITIVE: 'text-slate-400 border-slate-600 bg-slate-800/60',
};

const fmt = (iso) => (iso ? iso.replace('T', ' ').slice(0, 19) : '');

function StatusPill({ status }) {
  return (
    <span className={`px-2 py-0.5 rounded border text-[10px] font-bold font-mono ${STATUS_STYLE[status] || STATUS_STYLE.OPEN}`}>
      {status?.replace('_', ' ')}
    </span>
  );
}

function KillChain({ chain }) {
  return (
    <div className="grid grid-cols-7 gap-1">
      {chain.map((step) => (
        <div
          key={step.tactic}
          title={step.tactic}
          className={`px-1.5 py-2 rounded text-[10px] leading-tight text-center font-mono border ${
            step.observed
              ? 'bg-red-500/20 border-red-500/50 text-red-300 font-bold'
              : 'bg-slate-900/60 border-slate-800 text-slate-600'
          }`}
        >
          {step.tactic}
        </div>
      ))}
    </div>
  );
}

export default function Incidents() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get('id');

  const [incidents, setIncidents] = useState([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState('ACTIVE');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState(null);
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [intelIp, setIntelIp] = useState(null);
  const [intelData, setIntelData] = useState(null);

  const fetchList = useCallback(async () => {
    try {
      const res = await API.get('/incidents', {
        params: { status: filter || undefined, search: search || undefined, per_page: 100 },
      });
      setIncidents(res.data.incidents);
      setTotal(res.data.total);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, [filter, search]);

  const fetchDetail = useCallback(async (id) => {
    if (!id) { setDetail(null); return; }
    try {
      const res = await API.get(`/incidents/${id}`);
      setDetail(res.data);
      setNotes(res.data.analyst_notes || '');
    } catch (err) {
      setDetail(null);
    }
  }, []);

  useEffect(() => { fetchList(); }, [filter]);
  useEffect(() => { fetchDetail(selectedId); }, [selectedId]);

  // Select the first incident when nothing is selected yet
  useEffect(() => {
    if (!selectedId && incidents.length > 0) setSearchParams({ id: incidents[0].id }, { replace: true });
  }, [incidents, selectedId]);

  // Live refresh when the backend reports new alerts
  useEffect(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const token = encodeURIComponent(localStorage.getItem('siem_token') || '');
    const ws = new WebSocket(`${protocol}//${window.location.host}/ws/alerts?token=${token}`);
    ws.onmessage = () => {
      fetchList();
      if (selectedId) fetchDetail(selectedId);
    };
    return () => ws.close();
  }, [fetchList, fetchDetail, selectedId]);

  const update = async (payload) => {
    if (!detail) return;
    setSaving(true);
    try {
      await API.patch(`/incidents/${detail.id}`, payload);
      await Promise.all([fetchDetail(detail.id), fetchList()]);
    } catch (err) {
      console.error(err);
    } finally {
      setSaving(false);
    }
  };

  const inspectIp = async (ip) => {
    setIntelIp(ip);
    setIntelData(null);
    try {
      const res = await API.get(`/intel/${encodeURIComponent(ip)}`);
      setIntelData(res.data);
    } catch (err) {
      setIntelData({ error: err.response?.data?.detail || 'Threat intel lookup failed.' });
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-2xl font-extrabold text-slate-100 tracking-tight flex items-center gap-2">
            <Layers className="w-6 h-6 text-blue-400" /> Incidents
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Related alerts grouped by attacker IP or compromised account, within 2 hours of each other ({total} shown)
          </p>
        </div>
        <button
          onClick={() => { fetchList(); fetchDetail(selectedId); }}
          className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700"
          title="Refresh"
        >
          <RefreshCw className="w-4 h-4" />
        </button>
      </div>

      <div className="flex flex-col md:flex-row gap-3 md:items-center">
        <div className="flex gap-1 bg-slate-900/60 border border-slate-800 rounded-lg p-1">
          {FILTERS.map((f) => (
            <button
              key={f.label}
              onClick={() => setFilter(f.key)}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold ${
                filter === f.key ? 'bg-blue-600/30 text-blue-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); fetchList(); }} className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by IP, account, tactic or title..."
            className="w-full pl-9 pr-4 py-2 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-200 focus:outline-none focus:border-blue-500 font-mono"
          />
        </form>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        {/* List */}
        <div className="xl:col-span-2 space-y-2 max-h-[calc(100vh-16rem)] overflow-y-auto pr-1">
          {loading && <div className="p-6 text-center text-slate-500 font-mono text-sm">Loading incidents...</div>}
          {!loading && incidents.length === 0 && (
            <div className="soc-card p-8 text-center text-slate-500 font-mono text-sm">No incidents match this filter.</div>
          )}
          {incidents.map((inc) => (
            <button
              key={inc.id}
              onClick={() => setSearchParams({ id: inc.id })}
              className={`w-full text-left soc-card p-4 space-y-2 border transition-colors ${
                String(inc.id) === selectedId ? 'border-blue-500/60 bg-blue-500/5' : 'border-transparent hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <span className="text-[11px] text-slate-500 font-mono">#{inc.id}</span>
                </div>
                <StatusPill status={inc.status} />
              </div>
              <div className="text-sm font-bold text-slate-200">{inc.title}</div>
              <div className="flex flex-wrap gap-1">
                {inc.tactics.map((t) => (
                  <span key={t} className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300 font-mono">{t}</span>
                ))}
              </div>
              <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono">
                <span>{inc.alert_count} alert{inc.alert_count === 1 ? '' : 's'}</span>
                <span className="flex items-center gap-1"><Clock className="w-3 h-3" />{fmt(inc.last_seen)}</span>
              </div>
            </button>
          ))}
        </div>

        {/* Detail */}
        <div className="xl:col-span-3">
          {!detail ? (
            <div className="soc-card p-10 text-center text-slate-500 font-mono text-sm">Select an incident to investigate.</div>
          ) : (
            <div className="soc-card p-5 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={detail.severity} />
                    <StatusPill status={detail.status} />
                    <span className="text-xs text-slate-500 font-mono">Incident #{detail.id}</span>
                  </div>
                  <h3 className="text-lg font-bold text-slate-100">{detail.title}</h3>
                  <p className="text-xs text-slate-400 font-mono">{detail.summary}</p>
                  <p className="text-[11px] text-slate-500 font-mono">{fmt(detail.first_seen)} → {fmt(detail.last_seen)}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {detail.status !== 'INVESTIGATING' && detail.status !== 'RESOLVED' && detail.status !== 'FALSE_POSITIVE' && (
                    <button disabled={saving} onClick={() => update({ status: 'INVESTIGATING' })}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/40 flex items-center gap-1">
                      <Eye className="w-3.5 h-3.5" /> Investigate
                    </button>
                  )}
                  {(detail.status === 'OPEN' || detail.status === 'INVESTIGATING') ? (
                    <>
                      <button disabled={saving} onClick={() => update({ status: 'RESOLVED' })}
                        className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 flex items-center gap-1">
                        <CheckCircle className="w-3.5 h-3.5" /> Resolve
                      </button>
                      <button disabled={saving} onClick={() => update({ status: 'FALSE_POSITIVE' })}
                        className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 text-slate-300 border border-slate-700 flex items-center gap-1">
                        <ShieldOff className="w-3.5 h-3.5" /> False positive
                      </button>
                    </>
                  ) : (
                    <button disabled={saving} onClick={() => update({ status: 'OPEN' })}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 text-slate-300 border border-slate-700 flex items-center gap-1">
                      <RotateCcw className="w-3.5 h-3.5" /> Reopen
                    </button>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                {detail.entities.map((e) => {
                  const [kind, value] = [e.slice(0, e.indexOf(':')), e.slice(e.indexOf(':') + 1)];
                  return kind === 'ip' ? (
                    <button key={e} onClick={() => inspectIp(value)} title="Threat intel"
                      className="px-2 py-1 rounded bg-slate-800 border border-slate-700 text-xs font-mono text-blue-300 hover:border-blue-500/60 flex items-center gap-1">
                      <Globe className="w-3 h-3" /> {value}
                    </button>
                  ) : (
                    <span key={e} className="px-2 py-1 rounded bg-slate-800 border border-slate-700 text-xs font-mono text-amber-300 flex items-center gap-1">
                      <User className="w-3 h-3" /> {value}
                    </span>
                  );
                })}
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-bold text-slate-400 font-mono uppercase">MITRE ATT&CK kill chain</h4>
                <KillChain chain={detail.kill_chain} />
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-bold text-slate-400 font-mono uppercase">Timeline</h4>
                <ol className="relative border-l border-slate-800 ml-2 space-y-4">
                  {detail.alerts.map((a) => (
                    <li key={a.id} className="ml-4">
                      <span className="absolute -left-1.5 mt-1.5 w-3 h-3 rounded-full bg-slate-700 border-2 border-slate-950" />
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[11px] text-slate-500 font-mono">{fmt(a.timestamp)}</span>
                        <SeverityBadge severity={a.severity} />
                        <span className="text-sm font-bold text-slate-200">{a.attack_type}</span> <RuleSourceBadge ruleId={a.rule_id} />
                        <span className="text-[11px] text-slate-500 font-mono">{a.mitre_tactic}</span>
                      </div>
                      <p className="text-xs text-slate-400 mt-1">{a.description}</p>
                      <div className="mt-1 flex flex-wrap items-center gap-2">
                        <MitreBadge techniqueId={a.mitre_technique_id} techniqueName={a.mitre_technique_name} />
                        {a.raw_log && (
                          <code className="text-[10px] text-slate-500 font-mono truncate max-w-full block">{a.raw_log}</code>
                        )}
                      </div>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-bold text-slate-400 font-mono uppercase">Analyst notes</h4>
                <textarea
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  rows={3}
                  className="w-full p-3 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-200 focus:outline-none focus:border-blue-500 font-mono"
                  placeholder="Findings, containment steps, ticket links..."
                />
                <button disabled={saving || notes === (detail.analyst_notes || '')} onClick={() => update({ analyst_notes: notes })}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white">
                  Save notes
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      <ThreatIntelModal ip={intelIp} intelData={intelData} onClose={() => setIntelIp(null)} />
    </div>
  );
}
