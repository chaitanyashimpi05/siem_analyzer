import React, { useEffect, useState, useCallback } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Search, Download, Bell, ArrowRight } from 'lucide-react';
import API from '../services/api';
import { useLiveAlerts } from '../services/live';
import { useIntel } from '../components/IntelModal';
import {
  PageHeader, Severity, Status, SigmaTag, Mitre, Empty, Spinner, Modal, Pagination, fmtTime, saveBlob,
} from '../components/ui';

const PER_PAGE = 20;

function AlertDetail({ alert, onClose, onChanged, inspect }) {
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  useEffect(() => setNotes(alert?.analyst_notes || ''), [alert]);

  const patch = async (body) => {
    setSaving(true);
    try {
      await API.patch(`/alerts/${alert.id}`, body);
      await onChanged();
      if (body.status) onClose();
    } finally {
      setSaving(false);
    }
  };

  if (!alert) return null;
  const open = alert.status === 'OPEN';
  return (
    <Modal
      open
      onClose={onClose}
      width="max-w-2xl"
      title={<span className="flex items-center gap-2">{alert.attack_type} <SigmaTag ruleId={alert.rule_id} /></span>}
      footer={
        open ? (
          <>
            <button className="btn-secondary" disabled={saving} onClick={() => patch({ status: 'FALSE_POSITIVE' })}>False positive</button>
            <button className="btn-primary" disabled={saving} onClick={() => patch({ status: 'RESOLVED' })}>Resolve</button>
          </>
        ) : (
          <button className="btn-secondary" disabled={saving} onClick={() => patch({ status: 'OPEN' })}>Reopen</button>
        )
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          <Severity value={alert.severity} />
          <Status value={alert.status} />
          <Mitre id={alert.mitre_technique_id} name={alert.mitre_technique_name} />
          <span className="text-xs text-faint">{alert.mitre_tactic}</span>
        </div>

        <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2 text-sm">
          <dt className="text-muted">Time</dt><dd>{fmtTime(alert.timestamp)}</dd>
          <dt className="text-muted">Source IP</dt>
          <dd>
            <button className="font-mono text-accent hover:underline" onClick={() => inspect(alert.source_ip)}>{alert.source_ip}</button>
          </dd>
          {alert.username && (<><dt className="text-muted">Account</dt><dd className="font-mono">{alert.username}</dd></>)}
          <dt className="text-muted">Log source</dt><dd>{alert.log_source}</dd>
          {alert.incident_id && (
            <>
              <dt className="text-muted">Incident</dt>
              <dd>
                <Link to={`/incidents?id=${alert.incident_id}`} className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
                  #{alert.incident_id} <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </dd>
            </>
          )}
        </dl>

        <section className="space-y-1">
          <h3 className="text-sm font-medium">What happened</h3>
          <p className="text-sm text-muted">{alert.description}</p>
        </section>
        {alert.recommendation && (
          <section className="space-y-1">
            <h3 className="text-sm font-medium">Recommended action</h3>
            <p className="text-sm text-muted">{alert.recommendation}</p>
          </section>
        )}
        {alert.raw_log && (
          <section className="space-y-1">
            <h3 className="text-sm font-medium">Raw log line</h3>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-subtle p-3 font-mono text-xs text-muted">{alert.raw_log}</pre>
          </section>
        )}
        <section className="space-y-2">
          <h3 className="text-sm font-medium">Analyst notes</h3>
          <textarea className="textarea" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)}
                    placeholder="Findings, containment steps, ticket links…" />
          <button className="btn-secondary btn-sm" disabled={saving || notes === (alert.analyst_notes || '')}
                  onClick={() => patch({ analyst_notes: notes })}>
            Save notes
          </button>
        </section>
      </div>
    </Modal>
  );
}

export default function Alerts() {
  const [params, setParams] = useSearchParams();
  const severity = params.get('severity') || '';
  const status = params.get('status') || '';
  const search = params.get('search') || '';
  const page = Number(params.get('page') || 1);

  const [query, setQuery] = useState(search);
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);
  const { inspect, modal } = useIntel();

  const setFilter = (key, value) => {
    const next = new URLSearchParams(params);
    value ? next.set(key, value) : next.delete(key);
    if (key !== 'page') next.delete('page');
    setParams(next, { replace: true });
  };

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await API.get('/alerts', {
        params: { page, per_page: PER_PAGE, search: search || undefined, severity: severity || undefined, status: status || undefined },
      });
      setData(res.data);
      return res.data;
    } catch (err) {
      console.error(err);
    }
  }, [page, search, severity, status]);

  useEffect(() => { fetchAlerts(); }, [fetchAlerts]);
  useEffect(() => setQuery(search), [search]);
  useLiveAlerts(() => { if (page === 1) fetchAlerts(); });

  const refreshSelected = async () => {
    const fresh = await fetchAlerts();
    if (selected && fresh) setSelected(fresh.alerts.find((a) => a.id === selected.id) || selected);
  };

  const exportCsv = async () => {
    const res = await API.get('/alerts/export/csv', { responseType: 'blob' });
    saveBlob(res.data, 'siem_alerts.csv');
  };

  return (
    <>
      <PageHeader
        title="Alerts"
        subtitle="Every detection the rules have raised. Click one to see the details and triage it."
        actions={<button className="btn-secondary" onClick={exportCsv}><Download className="h-4 w-4" /> Export CSV</button>}
      />

      <div className="flex flex-col gap-2 md:flex-row">
        <form className="relative flex-1" onSubmit={(e) => { e.preventDefault(); setFilter('search', query.trim()); }}>
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <input className="input pl-9" value={query} onChange={(e) => setQuery(e.target.value)}
                 placeholder="Search IP, attack type, description or MITRE ID, then press Enter" />
        </form>
        <select className="input md:w-44" value={severity} onChange={(e) => setFilter('severity', e.target.value)} aria-label="Severity">
          <option value="">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select className="input md:w-44" value={status} onChange={(e) => setFilter('status', e.target.value)} aria-label="Status">
          <option value="">All statuses</option>
          <option value="OPEN">Open</option>
          <option value="RESOLVED">Resolved</option>
          <option value="FALSE_POSITIVE">False positive</option>
        </select>
      </div>

      <div className="card overflow-hidden">
        {!data ? (
          <Spinner />
        ) : data.alerts.length === 0 ? (
          <Empty icon={Bell} title="No alerts match">Try clearing a filter or loading the demo logs from the dashboard.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="table-head">
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Alert</th>
                  <th className="px-4 py-3 font-medium">Source</th>
                  <th className="hidden px-4 py-3 font-medium lg:table-cell">Technique</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="hidden px-4 py-3 font-medium md:table-cell">Time</th>
                </tr>
              </thead>
              <tbody>
                {data.alerts.map((a) => (
                  <tr key={a.id} className="table-row cursor-pointer" onClick={() => setSelected(a)}>
                    <td className="px-4 py-3"><Severity value={a.severity} /></td>
                    <td className="max-w-xs px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-medium">{a.attack_type}</span>
                        <SigmaTag ruleId={a.rule_id} />
                      </div>
                      {a.incident_id && <div className="text-xs text-faint">Incident #{a.incident_id}</div>}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">{a.source_ip}</td>
                    <td className="hidden px-4 py-3 lg:table-cell" onClick={(e) => e.stopPropagation()}>
                      <Mitre id={a.mitre_technique_id} />
                    </td>
                    <td className="px-4 py-3"><Status value={a.status} /></td>
                    <td className="hidden whitespace-nowrap px-4 py-3 text-xs text-muted md:table-cell">{fmtTime(a.timestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && data.total > 0 && (
          <Pagination page={page} totalPages={data.total_pages} total={data.total} noun="alerts" onPage={(p) => setFilter('page', String(p))} />
        )}
      </div>

      <AlertDetail alert={selected} onClose={() => setSelected(null)} onChanged={refreshSelected} inspect={inspect} />
      {modal}
    </>
  );
}
