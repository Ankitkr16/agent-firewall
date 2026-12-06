import React from 'react';

export const DecisionBadge: React.FC<{ decision?: string | null }> = ({ decision }) => {
  const val = (decision || 'UNKNOWN').toUpperCase();
  const styles =
    val === 'ALLOW'
      ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
      : val === 'FLAG'
      ? 'bg-amber-500/15 text-amber-400 border-amber-500/30'
      : 'bg-rose-500/15 text-rose-400 border-rose-500/30';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-mono font-semibold border rounded ${styles}`}>
      {val}
    </span>
  );
};

export const RiskBadge: React.FC<{ risk?: string | null }> = ({ risk }) => {
  const val = (risk || 'LOW').toUpperCase();
  const styles =
    val === 'LOW'
      ? 'bg-slate-700/40 text-slate-300 border-slate-600'
      : val === 'MEDIUM'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : val === 'HIGH'
      ? 'bg-orange-500/15 text-orange-300 border-orange-500/30'
      : 'bg-rose-500/20 text-rose-300 border-rose-500/50';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-mono border rounded ${styles}`}>
      {val}
    </span>
  );
};
