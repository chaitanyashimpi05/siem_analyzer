import React from 'react';
import { Shield, Layers, ShieldCheck, Activity } from 'lucide-react';

const POINTS = [
  { icon: Activity, title: 'Live detection', text: 'Watches log files and raises alerts the moment an attack lands.' },
  { icon: Layers, title: 'Incidents, not noise', text: 'Related alerts are grouped by attacker and mapped to MITRE ATT&CK.' },
  { icon: ShieldCheck, title: 'Community rules', text: 'Runs SigmaHQ detection rules alongside 16 built-in detectors.' },
];

export default function AuthShell({ title, subtitle, children }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <div className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-sm space-y-8 animate-fade-up">
          <div className="flex items-center gap-2.5">
            <div className="grid h-9 w-9 place-items-center rounded-lg bg-accent text-accent-fg"><Shield className="h-5 w-5" /></div>
            <span className="text-lg font-semibold">Aether</span>
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            <p className="mt-1.5 text-sm text-muted">{subtitle}</p>
          </div>
          {children}
        </div>
      </div>

      <div className="relative hidden overflow-hidden bg-[#4f46e5] lg:block">
        <div className="absolute -right-24 -top-24 h-96 w-96 rounded-full bg-white/10" />
        <div className="absolute -bottom-32 -left-16 h-[28rem] w-[28rem] rounded-full bg-white/5" />
        <div className="relative flex h-full flex-col justify-center gap-8 p-14 text-white">
          <h2 className="max-w-md text-3xl font-semibold leading-tight">See attacks as they happen, and the story behind them.</h2>
          <div className="space-y-5">
            {POINTS.map(({ icon: Icon, title: t, text }) => (
              <div key={t} className="flex gap-3">
                <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-white/15"><Icon className="h-4 w-4" /></div>
                <div>
                  <div className="font-medium">{t}</div>
                  <div className="text-sm text-white/75">{text}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export function Field({ label, ...props }) {
  return (
    <label className="block space-y-1.5">
      <span className="text-sm font-medium">{label}</span>
      <input className="input h-10" {...props} />
    </label>
  );
}
