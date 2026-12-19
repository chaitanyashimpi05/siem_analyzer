import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Crosshair, Loader2, Radio } from 'lucide-react';
import API from '../services/api';
import { useLiveAlerts } from '../services/live';

const LABELS = {
  'account-takeover': 'Account takeover',
  'web-attack': 'Web attack',
  recon: 'Reconnaissance',
  'brute-force': 'Brute force',
  'http-flood': 'HTTP flood',
};

// Public demo only: launch a simulated attack and watch the alerts arrive.
export default function AttackPanel({ scenarios }) {
  const [status, setStatus] = useState(null);
  const [choice, setChoice] = useState(scenarios[0]?.name);
  const [error, setError] = useState('');
  const [seen, setSeen] = useState(0);

  const refresh = useCallback(async () => {
    try {
      setStatus((await API.get('/demo/simulation')).data);
    } catch {
      /* the panel just stays idle */
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    if (!status?.running) return;
    const id = setInterval(refresh, 2000);
    return () => clearInterval(id);
  }, [status?.running, refresh]);
  useLiveAlerts((msg) => setSeen((n) => n + (msg.count || 0)));

  const launch = async () => {
    setError('');
    setSeen(0);
    try {
      setStatus((await API.post('/demo/simulation', { scenario: choice })).data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not start the attack.');
      refresh();
    }
  };

  const running = status?.running;
  const selected = scenarios.find((s) => s.name === choice);

  return (
    <div className="card overflow-hidden">
      <div className="grid gap-0 lg:grid-cols-[1fr_20rem]">
        <div className="space-y-4 p-5">
          <div className="flex items-center gap-2">
            <div className="grid h-8 w-8 place-items-center rounded-lg bg-crit/10 text-crit"><Crosshair className="h-4 w-4" /></div>
            <div>
              <h2 className="section-title">Attack this server</h2>
              <p className="text-sm text-muted">Pick a scenario. Its log lines are written in real time and the SIEM detects them live.</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {scenarios.map((s) => (
              <button
                key={s.name}
                disabled={running}
                onClick={() => setChoice(s.name)}
                className={`rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors disabled:opacity-60 ${
                  choice === s.name ? 'border-accent bg-accent/10 text-accent' : 'border-line text-muted hover:text-fg'
                }`}
              >
                {LABELS[s.name] || s.name}
              </button>
            ))}
          </div>
          {selected && <p className="text-sm text-muted">{selected.description}</p>}
          {error && <p className="text-sm text-crit">{error}</p>}
        </div>

        <div className="flex flex-col justify-center gap-3 border-t border-line bg-subtle/50 p-5 lg:border-l lg:border-t-0">
          {running ? (
            <>
              <div className="flex items-center gap-2 text-sm font-medium">
                <Loader2 className="h-4 w-4 animate-spin text-accent" />
                Running: {LABELS[status.scenario] || status.scenario}
              </div>
              <div className="text-sm text-muted">
                {status.lines_written} log lines written · <span className="font-medium text-fg">{seen}</span> alerts so far
              </div>
              <Link to="/incidents" className="text-sm font-medium text-accent hover:underline">Watch the incident build up →</Link>
            </>
          ) : (
            <>
              <button className="btn-primary w-full" onClick={launch} disabled={!choice || status === null}>
                <Radio className="h-4 w-4" /> Launch attack
              </button>
              <p className="text-xs text-faint">
                {status?.last_scenario
                  ? `Last run: ${LABELS[status.last_scenario] || status.last_scenario}, ${status.lines_written} lines.`
                  : 'Simulated traffic only: documentation IP ranges, nothing leaves this server.'}
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
