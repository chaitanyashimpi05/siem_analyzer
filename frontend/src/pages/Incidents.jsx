import React, { useEffect, useState, useCallback, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Layers, Search, Globe, User, Clock } from 'lucide-react';
import API from '../services/api';
import { useLiveAlerts } from '../services/live';
import { useIntel } from '../components/IntelModal';
import { PageHeader, Severity, Status, SigmaTag, Mitre, Empty, Spinner, Tabs, fmtTime } from '../components/ui';

const FILTERS = [
  { value: 'ACTIVE', label: 'Active' },
  { value: '', label: 'All' },
  { value: 'RESOLVED', label: 'Resolved' },
  { value: 'FALSE_POSITIVE', label: 'False positive' },
];

function KillChain({ chain }) {
  const seen = chain.filter((s) => s.observed).length;
  return (
    <section className="space-y-2">
      <div className="flex items-baseline justify-between">
        <h3 className="text-sm font-medium">MITRE ATT&CK coverage</h3>
        <span className="text-xs text-muted">{seen} of {chain.length} tactics observed</span>
      </div>
      <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 xl:grid-cols-7">
        {chain.map((step) => (
          <div
            key={step.tactic}
            className={`rounded-lg px-2 py-1.5 text-center text-[11px] leading-tight ${
              step.observed ? 'bg-crit/10 font-medium text-crit ring-1 ring-crit/30' : 'bg-subtle text-faint'
            }`}
          >
            {step.tactic}
          </div>
        ))}
      </div>
    </section>
  );
}

function IncidentDetail({ incident, onUpdate, saving, inspect }) {
  const [notes, setNotes] = useState('');
  useEffect(() => setNotes(incident.analyst_notes || ''), [incident]);
  const active = incident.status === 'OPEN' || incident.status === 'INVESTIGATING';

  return (
    <div className="card card-pad space-y-6 animate-fade-up">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Severity value={incident.severity} />
            <Status value={incident.status} />
            <span className="text-xs text-faint">#{incident.id}</span>
          </div>
          <h2 className="text-lg font-semibold leading-snug">{incident.title}</h2>
          <p className="text-sm text-muted">{incident.summary}</p>
          <p className="flex items-center gap-1.5 text-xs text-faint">
            <Clock className="h-3.5 w-3.5" /> {fmtTime(incident.first_seen)} → {fmtTime(incident.last_seen)}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          {incident.status === 'OPEN' && (
            <button className="btn-secondary btn-sm" disabled={saving} onClick={() => onUpdate({ status: 'INVESTIGATING' })}>Investigate</button>
          )}
          {active ? (
            <>
              <button className="btn-secondary btn-sm" disabled={saving} onClick={() => onUpdate({ status: 'FALSE_POSITIVE' })}>False positive</button>
              <button className="btn-primary btn-sm" disabled={saving} onClick={() => onUpdate({ status: 'RESOLVED' })}>Resolve</button>
            </>
          ) : (
            <button className="btn-secondary btn-sm" disabled={saving} onClick={() => onUpdate({ status: 'OPEN' })}>Reopen</button>
          )}
        </div>
      </div>

      {incident.entities.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {incident.entities.map((e) => {
            const i = e.indexOf(':');
            const kind = e.slice(0, i), value = e.slice(i + 1);
            return kind === 'ip' ? (
              <button key={e} onClick={() => inspect(value)} title="Show threat intel"
                      className="chip h-7 bg-subtle px-2.5 text-xs text-fg hover:text-accent">
                <Globe className="h-3.5 w-3.5" /><span className="font-mono">{value}</span>
              </button>
            ) : (
              <span key={e} className="chip h-7 bg-subtle px-2.5 text-xs text-fg">
                <User className="h-3.5 w-3.5" /><span className="font-mono">{value}</span>
              </span>
            );
          })}
        </div>
      )}

      <KillChain chain={incident.kill_chain} />

      <section className="space-y-3">
        <h3 className="text-sm font-medium">Timeline · {incident.alerts.length} alerts</h3>
        <ol className="relative space-y-4 border-l border-line pl-5">
          {incident.alerts.map((a) => (
            <li key={a.id} className="relative">
              <span className="absolute -left-[25px] top-1.5 h-2.5 w-2.5 rounded-full bg-surface ring-2 ring-line" />
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs tabular-nums text-faint">{fmtTime(a.timestamp).slice(11) || fmtTime(a.timestamp)}</span>
                <span className="text-sm font-medium">{a.attack_type}</span>
                <Severity value={a.severity} />
                <SigmaTag ruleId={a.rule_id} />
              </div>
              <p className="mt-1 text-sm text-muted">{a.description}</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <Mitre id={a.mitre_technique_id} name={a.mitre_technique_name} />
                <span className="text-xs text-faint">{a.mitre_tactic}</span>
              </div>
            </li>
          ))}
        </ol>
      </section>

      <section className="space-y-2">
        <h3 className="text-sm font-medium">Analyst notes</h3>
        <textarea className="textarea" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)}
                  placeholder="Findings, containment steps, ticket links…" />
        <button className="btn-secondary btn-sm" disabled={saving || notes === (incident.analyst_notes || '')}
                onClick={() => onUpdate({ analyst_notes: notes })}>
          Save notes
        </button>
      </section>
    </div>
  );
}

export default function Incidents() {
  const [params, setParams] = useSearchParams();
  const selectedId = params.get('id');
  const [filter, setFilter] = useState('ACTIVE');
  const [query, setQuery] = useState('');
  const [list, setList] = useState(null);
  const [detail, setDetail] = useState(null);
  const [saving, setSaving] = useState(false);
  const { inspect, modal } = useIntel();
  const detailRef = useRef(null);

  const select = (id) => {
    setParams({ id });
    // On narrow screens the detail sits below the list, so bring it into view.
    if (window.matchMedia('(max-width: 1279px)').matches) {
      setTimeout(() => detailRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
    }
  };

  const fetchList = useCallback(async () => {
    try {
      const res = await API.get('/incidents', { params: { status: filter || undefined, search: query || undefined, per_page: 100 } });
      setList(res.data);
    } catch (err) {
      console.error(err);
    }
  }, [filter, query]);

  const fetchDetail = useCallback(async (id) => {
    if (!id) return setDetail(null);
    try {
      setDetail((await API.get(`/incidents/${id}`)).data);
    } catch {
      setDetail(null);
    }
  }, []);

  useEffect(() => { fetchList(); }, [filter]);              // search runs on Enter
  useEffect(() => { fetchDetail(selectedId); }, [selectedId, fetchDetail]);
  useEffect(() => {
    if (!selectedId && list?.incidents?.length) setParams({ id: list.incidents[0].id }, { replace: true });
  }, [list, selectedId, setParams]);
  useLiveAlerts(() => { fetchList(); if (selectedId) fetchDetail(selectedId); });

  const update = async (body) => {
    setSaving(true);
    try {
      await API.patch(`/incidents/${detail.id}`, body);
      await Promise.all([fetchDetail(detail.id), fetchList()]);
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Incidents"
        subtitle="Related alerts grouped by attacker IP or compromised account, within 2 hours of each other."
      />

      <div className="flex flex-col gap-2 md:flex-row md:items-center">
        <Tabs value={filter} onChange={setFilter} options={FILTERS} />
        <form className="relative flex-1" onSubmit={(e) => { e.preventDefault(); fetchList(); }}>
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <input className="input pl-9" value={query} onChange={(e) => setQuery(e.target.value)}
                 placeholder="Search IP, account, tactic or title, then press Enter" />
        </form>
      </div>

      {!list ? (
        <Spinner />
      ) : list.incidents.length === 0 ? (
        <div className="card"><Empty icon={Layers} title="No incidents here">Incidents appear when alerts are detected. Try another filter.</Empty></div>
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[22rem_1fr]">
          <div className="space-y-2 xl:max-h-[calc(100vh-13rem)] xl:overflow-y-auto xl:pr-1">
            {list.incidents.map((inc) => {
              const active = String(inc.id) === selectedId;
              return (
                <button
                  key={inc.id}
                  onClick={() => select(inc.id)}
                  className={`card w-full space-y-2 p-4 text-left transition-colors ${
                    active ? 'border-accent ring-2 ring-accent/15' : 'hover:border-faint/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <Severity value={inc.severity} />
                    <Status value={inc.status} />
                  </div>
                  <div className="text-sm font-medium leading-snug">{inc.title}</div>
                  <div className="flex items-center justify-between text-xs text-muted">
                    <span>{inc.alert_count} alert{inc.alert_count === 1 ? '' : 's'} · {inc.tactics.length} tactic{inc.tactics.length === 1 ? '' : 's'}</span>
                    <span>{fmtTime(inc.last_seen).slice(5, 16)}</span>
                  </div>
                </button>
              );
            })}
          </div>
          <div ref={detailRef} className="scroll-mt-20">
            {detail ? <IncidentDetail incident={detail} onUpdate={update} saving={saving} inspect={inspect} />
                    : <div className="card"><Spinner /></div>}
          </div>
        </div>
      )}
      {modal}
    </>
  );
}
