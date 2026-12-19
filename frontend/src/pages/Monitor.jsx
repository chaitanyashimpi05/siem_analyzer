import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Play, Square, Radio, FolderOpen, Terminal } from 'lucide-react';
import API from '../services/api';
import { useLive } from '../services/live';
import { PageHeader, Severity, Empty } from '../components/ui';

const STEPS = [
  ['Watch', 'New lines appended to files in logs/ are read as they arrive, like tail -f.'],
  ['Detect', 'Every built-in and Sigma rule runs over each file’s recent events.'],
  ['Correlate', 'New alerts join the incident for the same attacker IP or account.'],
  ['Notify', 'Alerts reach this dashboard instantly, plus email or chat if configured.'],
];

export default function Monitor() {
  const [active, setActive] = useState(null);
  const [busy, setBusy] = useState(false);
  const { connected, recent } = useLive();

  useEffect(() => {
    API.get('/monitor/status').then((res) => setActive(res.data.active)).catch(() => setActive(false));
  }, []);

  const toggle = async () => {
    setBusy(true);
    try {
      const res = await API.post(active ? '/monitor/stop' : '/monitor/start');
      setActive(res.data?.active ?? !active);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="Live monitor" subtitle="Watch the logs/ folder and raise alerts the moment an attack is written to it." />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="card card-pad flex flex-col justify-between gap-6">
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-sm text-muted"><FolderOpen className="h-4 w-4" /> logs/</div>
            <div className="flex items-center gap-3">
              <span className="relative flex h-3 w-3">
                {active && <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok opacity-60" />}
                <span className={`relative inline-flex h-3 w-3 rounded-full ${active ? 'bg-ok' : 'bg-faint'}`} />
              </span>
              <span className="text-xl font-semibold">{active === null ? 'Checking…' : active ? 'Monitoring' : 'Stopped'}</span>
            </div>
            <p className="text-sm text-muted">
              Dashboard connection: {connected ? 'live' : 'reconnecting…'}
            </p>
          </div>
          <button className={active ? 'btn-secondary w-full' : 'btn-primary w-full'} disabled={busy || active === null} onClick={toggle}>
            {active ? <><Square className="h-4 w-4" /> Stop monitoring</> : <><Play className="h-4 w-4" /> Start monitoring</>}
          </button>
        </div>

        <div className="card card-pad lg:col-span-2">
          <h2 className="section-title">How it works</h2>
          <ol className="mt-4 grid gap-4 sm:grid-cols-2">
            {STEPS.map(([title, text], i) => (
              <li key={title} className="flex gap-3">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-full bg-accent/10 text-sm font-semibold text-accent">{i + 1}</span>
                <div>
                  <div className="text-sm font-medium">{title}</div>
                  <div className="text-sm text-muted">{text}</div>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </div>

      <div className="card">
        <div className="flex items-center justify-between px-5 py-4">
          <h2 className="section-title flex items-center gap-2"><Radio className="h-4 w-4 text-accent" /> Activity</h2>
          <span className="text-xs text-faint">this session</span>
        </div>
        {recent.length === 0 ? (
          <Empty icon={Terminal} title="Waiting for activity">
            Start monitoring, then run <code className="rounded bg-subtle px-1.5 py-0.5 font-mono text-xs">python -m simulator</code> in a terminal to stream a simulated attack.
          </Empty>
        ) : (
          <ul className="divide-y divide-line border-t border-line">
            {recent.map((msg, i) => (
              <li key={i} className="flex flex-col gap-2 px-5 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-3">
                  <span className="text-xs tabular-nums text-faint">{msg.receivedAt.toLocaleTimeString()}</span>
                  <span className="text-sm">
                    <span className="font-medium">{msg.filename}</span>
                    <span className="text-muted"> · {msg.events_count} event{msg.events_count === 1 ? '' : 's'} → </span>
                    <Link to="/alerts" className="font-medium text-accent hover:underline">{msg.count} alert{msg.count === 1 ? '' : 's'}</Link>
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(msg.alerts || []).slice(0, 3).map((a, j) => (
                    <span key={j} className="flex items-center gap-1.5 text-xs text-muted">
                      <Severity value={a.severity} /> {a.attack_type}
                    </span>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
