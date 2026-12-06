import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { DecisionBadge, RiskBadge } from '../../components/Badges';
import { ActionRecordItem } from '../../types';

export const AuthorizationCenterPage: React.FC = () => {
  const [actions, setActions] = useState<ActionRecordItem[]>([]);
  const [riskFilter, setRiskFilter] = useState('');

  useEffect(() => {
    api.get('/security/actions').then((r) => setActions(r.data));
  }, []);

  const filtered = actions.filter((a) => !riskFilter || a.risk_tier === riskFilter);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Risk &amp; Authorization Center</h1>
          <p className="text-xs text-slate-400">
            Deterministic policy enforcement, impact reversibility, and risk-adaptive action authorization
          </p>
        </div>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          className="px-3 py-1.5 rounded bg-obsidian-900 border border-obsidian-700 text-xs text-slate-200"
        >
          <option value="">All Risk Levels</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
      </div>

      <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian-850 text-slate-400 font-mono">
            <tr>
              <th className="px-4 py-2.5">Tool</th>
              <th className="px-4 py-2.5">Risk Level</th>
              <th className="px-4 py-2.5">Risk / Trust</th>
              <th className="px-4 py-2.5">Reversibility</th>
              <th className="px-4 py-2.5">Triggered Rules</th>
              <th className="px-4 py-2.5">Decision</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-obsidian-800">
            {filtered.map((a: any) => {
              const auth = a.authorization_details || {};
              return (
                <tr key={a.id} className="hover:bg-obsidian-850/50">
                  <td className="px-4 py-2.5 font-mono text-cyan-300">{a.tool_name}</td>
                  <td className="px-4 py-2.5"><RiskBadge risk={a.risk_tier} /></td>
                  <td className="px-4 py-2.5 font-mono">
                    {a.risk_score ?? 0} / {a.trust_score ?? 0}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                    {auth.impact_reversibility || '—'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-amber-300">
                    {(auth.triggered_rules || []).join(', ') || 'NONE'}
                  </td>
                  <td className="px-4 py-2.5"><DecisionBadge decision={a.decision} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const DLPMonitoringPage: React.FC = () => {
  const [events, setEvents] = useState<any[]>([]);
  useEffect(() => {
    api.get('/security/dlp-events').then((r) => setEvents(r.data));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">Data Leakage Prevention (DLP) Monitor</h1>
        <p className="text-xs text-slate-400">
          Outbound secret, PII, financial identifier, and destination policy inspection
        </p>
      </div>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800 text-xs">
        {events.length === 0 ? (
          <div className="p-6 text-slate-500 text-center">No DLP alerts recorded yet.</div>
        ) : (
          events.map((ev) => {
            const dlp = ev.dlp_details || {};
            return (
              <div key={ev.id} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <DecisionBadge decision={ev.decision} />
                  <span className="font-mono text-cyan-300">{ev.tool_name}</span>
                  <span className="px-2 py-0.5 rounded font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30">
                    {dlp.data_classification}
                  </span>
                  {dlp.outbound_destination && (
                    <span className="font-mono text-amber-300">
                      Dest: {dlp.outbound_destination} ({dlp.destination_status})
                    </span>
                  )}
                </div>
                <div className="text-slate-300">{dlp.explanation}</div>
                {dlp.findings?.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {dlp.findings.map((f: any, idx: number) => (
                      <span key={idx} className="font-mono text-[11px] px-2 py-0.5 rounded bg-obsidian-950 border border-obsidian-800 text-slate-300">
                        {f.rule_id} • {f.category} ({f.matched_preview})
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};

export const ProvenanceExplorerPage: React.FC = () => {
  const [records, setRecords] = useState<any[]>([]);
  useEffect(() => {
    api.get('/security/provenance').then((r) => setRecords(r.data));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">Provenance &amp; Taint Explorer</h1>
        <p className="text-xs text-slate-400">
          Source-aware data lineage tracking untrusted external content into downstream tool parameters
        </p>
      </div>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian-850 text-slate-400 font-mono">
            <tr>
              <th className="px-4 py-2.5">Session</th>
              <th className="px-4 py-2.5">Source Type</th>
              <th className="px-4 py-2.5">Trust Class</th>
              <th className="px-4 py-2.5">Tainted</th>
              <th className="px-4 py-2.5">Propagated To</th>
              <th className="px-4 py-2.5">Excerpt</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-obsidian-800">
            {records.length === 0 ? (
              <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-500">No provenance records logged yet.</td></tr>
            ) : (
              records.map((rec) => (
                <tr key={rec.id}>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{String(rec.session_id).slice(0, 12)}</td>
                  <td className="px-4 py-2.5 font-mono text-cyan-300">{rec.source_type}</td>
                  <td className="px-4 py-2.5 font-mono">{rec.trust_classification}</td>
                  <td className="px-4 py-2.5 font-mono">
                    <span className={rec.is_tainted ? 'text-amber-300' : 'text-emerald-400'}>
                      {rec.is_tainted ? 'TAINTED' : 'CLEAN'}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-rose-300">
                    {(rec.taint_propagated_to || []).join(', ') || '—'}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300 max-w-md truncate">{rec.content_excerpt}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const MultiStepTimelinePage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  useEffect(() => {
    api.get('/security/multistep-sequences').then((r) => setItems(r.data));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">Multi-Step Attack &amp; Sequence Timeline</h1>
        <p className="text-xs text-slate-400">
          Session-level behavioral chains combining Isolation Forest scores with deterministic sequence rules
        </p>
      </div>
      <div className="space-y-3 text-xs">
        {items.length === 0 ? (
          <div className="p-6 rounded bg-obsidian-900 border border-obsidian-700 text-center text-slate-500">
            No multi-step sequence anomalies detected yet.
          </div>
        ) : (
          items.map((it) => (
            <div key={it.id} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <DecisionBadge decision={it.decision} />
                  <RiskBadge risk={it.risk_tier} />
                  <span className="font-mono text-cyan-300">{it.tool_name}</span>
                  <span className="font-mono text-slate-400">Session: {String(it.session_id).slice(0, 14)}</span>
                </div>
                <span className="font-mono text-slate-500">IF Score: {it.anomaly_score}</span>
              </div>
              <div className="text-slate-200">{it.sequence_details?.explanation}</div>
              {it.sequence_details?.detected_patterns?.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {it.sequence_details.detected_patterns.map((p: string) => (
                    <span key={p} className="font-mono text-[11px] px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                      {p}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
};
