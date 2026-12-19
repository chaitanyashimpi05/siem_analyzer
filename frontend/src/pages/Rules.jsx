import React, { useEffect, useState, useCallback } from 'react';
import { Search, ChevronRight, AlertCircle, RotateCw, ShieldCheck } from 'lucide-react';
import API from '../services/api';
import { useAuth } from '../services/authContext';
import { PageHeader, Severity, Mitre, Empty, Spinner, Tabs, fmtTime } from '../components/ui';

const logsource = (ls) => (ls ? Object.entries(ls).map(([k, v]) => `${k}: ${v}`).join(' · ') : '');

function RuleRow({ rule }) {
  const [open, setOpen] = useState(false);
  const sigma = rule.engine === 'sigma';
  return (
    <li>
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-subtle/60">
        <ChevronRight className={`h-4 w-4 shrink-0 text-faint transition-transform ${open ? 'rotate-90' : ''}`} />
        <span className={`chip shrink-0 ${sigma ? 'bg-sigma/10 text-sigma' : 'bg-accent/10 text-accent'}`}>{sigma ? 'Sigma' : 'Built-in'}</span>
        <span className="min-w-0 flex-1 truncate text-sm font-medium">{rule.title}</span>
        <span className="hidden text-xs text-faint md:inline">{rule.tactic}</span>
        <span className={`w-16 shrink-0 text-right text-sm tabular-nums ${rule.alert_count ? 'font-medium' : 'text-faint'}`}>
          {rule.alert_count} hit{rule.alert_count === 1 ? '' : 's'}
        </span>
      </button>
      {open && (
        <div className="space-y-3 px-5 pb-4 pl-12 text-sm animate-fade-up">
          {rule.description && <p className="whitespace-pre-line text-muted">{rule.description}</p>}
          <div className="flex flex-wrap items-center gap-2">
            {sigma && <Severity value={rule.severity} />}
            <Mitre id={rule.technique_id} />
            <span className="font-mono text-xs text-faint">{rule.rule_id}</span>
          </div>
          {sigma && (
            <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-sm">
              <dt className="text-muted">Author</dt><dd>{rule.author}</dd>
              <dt className="text-muted">Log source</dt><dd>{logsource(rule.logsource)}</dd>
              <dt className="text-muted">Status</dt><dd>{rule.status}, level {rule.level}</dd>
              <dt className="text-muted">File</dt><dd className="font-mono text-xs">{rule.path}</dd>
              {rule.falsepositives?.length > 0 && (<><dt className="text-muted">False positives</dt><dd>{rule.falsepositives.join('; ')}</dd></>)}
            </dl>
          )}
          {rule.last_fired && <p className="text-xs text-faint">Last fired {fmtTime(rule.last_fired)}</p>}
        </div>
      )}
    </li>
  );
}

export default function Rules() {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [tab, setTab] = useState('all');
  const [query, setQuery] = useState('');
  const [reloading, setReloading] = useState(false);
  const [error, setError] = useState('');

  const fetchRules = useCallback(async () => {
    try {
      setData((await API.get('/rules')).data);
      setError('');
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not load detection rules.');
    }
  }, []);
  useEffect(() => { fetchRules(); }, [fetchRules]);

  const reload = async () => {
    setReloading(true);
    try {
      setData((await API.post('/rules/reload')).data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Reload failed.');
    } finally {
      setReloading(false);
    }
  };

  const q = query.trim().toLowerCase();
  const match = (r) => !q || [r.title, r.tactic, r.technique_id, r.author, r.rule_id, r.path, r.reason]
    .some((v) => v && String(v).toLowerCase().includes(q));

  const rules = data ? [
    ...(tab === 'all' || tab === 'builtin' ? data.builtin : []),
    ...(tab === 'all' || tab === 'sigma' ? data.sigma : []),
  ].filter(match) : [];
  const skipped = data && (tab === 'all' || tab === 'skipped') ? data.skipped.filter(match) : [];
  const firing = data ? [...data.builtin, ...data.sigma].filter((r) => r.alert_count > 0).length : 0;

  return (
    <>
      <PageHeader
        title="Detection rules"
        subtitle="Built-in detectors and SigmaHQ community rules (Detection Rule License 1.1)."
        actions={user?.role === 'Admin' && (
          <button className="btn-secondary" onClick={reload} disabled={reloading} title="Re-read the Sigma rule folder">
            <RotateCw className={`h-4 w-4 ${reloading ? 'animate-spin' : ''}`} /> Reload Sigma rules
          </button>
        )}
      />

      {error && <div className="rounded-lg bg-crit/10 px-3 py-2 text-sm text-crit">{error}</div>}
      {data && !data.sigma_enabled && (
        <div className="rounded-lg bg-med/15 px-3 py-2 text-sm">Sigma rules are turned off (SIGMA_ENABLED=false). Only built-in rules run.</div>
      )}

      {data && (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[['Built-in rules', data.builtin.length], ['Sigma rules loaded', data.sigma.length],
            ['Rules that have fired', firing], ['Sigma files skipped', data.skipped.length]].map(([label, value]) => (
            <div key={label} className="card card-pad">
              <div className="text-sm text-muted">{label}</div>
              <div className="mt-2 text-2xl font-semibold tabular-nums">{value}</div>
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-col gap-2 md:flex-row md:items-center">
        <Tabs value={tab} onChange={setTab} options={[
          { value: 'all', label: 'All' },
          { value: 'builtin', label: 'Built-in', count: data?.builtin.length },
          { value: 'sigma', label: 'Sigma', count: data?.sigma.length },
          { value: 'skipped', label: 'Skipped', count: data?.skipped.length },
        ]} />
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <input className="input pl-9" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by title, tactic, technique, author or file" />
        </div>
      </div>

      {!data && !error ? <Spinner /> : (
        <>
          {tab !== 'skipped' && (
            <div className="card overflow-hidden">
              {rules.length === 0 ? <Empty icon={ShieldCheck} title="No rules match" /> : (
                <ul className="divide-y divide-line">{rules.map((r) => <RuleRow key={r.rule_id} rule={r} />)}</ul>
              )}
            </div>
          )}
          {(skipped.length > 0 || tab === 'skipped') && (
            <div className="card">
              <div className="space-y-1 px-5 py-4">
                <h2 className="section-title flex items-center gap-2"><AlertCircle className="h-4 w-4 text-med" /> Skipped Sigma files</h2>
                <p className="text-sm text-muted">These use features or log sources this SIEM can't evaluate faithfully, so they don't run.</p>
              </div>
              {skipped.length === 0 ? <Empty title="Nothing skipped">Every Sigma file in the folder loaded.</Empty> : (
                <ul className="divide-y divide-line border-t border-line">
                  {skipped.map((s) => (
                    <li key={s.path} className="px-5 py-3 text-sm">
                      <div className="font-medium">{s.title}</div>
                      <div className="font-mono text-xs text-faint">{s.path}</div>
                      <div className="mt-1 text-muted">{s.reason}</div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </>
  );
}
