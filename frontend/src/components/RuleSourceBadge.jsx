import React from 'react';

// Marks alerts raised by a SigmaHQ community rule rather than a built-in detector.
export default function RuleSourceBadge({ ruleId }) {
  if (!ruleId || !ruleId.startsWith('sigma:')) return null;
  return (
    <span
      title={`Sigma rule ${ruleId.slice(6)}`}
      className="px-1.5 py-0.5 rounded border border-violet-500/40 bg-violet-500/10 text-violet-300 text-[10px] font-bold font-mono"
    >
      SIGMA
    </span>
  );
}
