import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { DecisionBadge, RiskBadge } from '../../components/Badges';
import { ActionRecordItem } from '../../types';

export const ActionsPage: React.FC = () => {
  const [actions, setActions] = useState<ActionRecordItem[]>([]);
  const [selected, setSelected] = useState<ActionRecordItem | null>(null);

  useEffect(() => {
    api.get('/security/actions').then((r) => {
      setActions(r.data);
      if (r.data.length) setSelected(r.data[0]);
    });
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">Action Interception Logs</h1>
        <p className="text-xs text-slate-400">Full inspection of intercepted ActionRecords, multi-layer scores, and execution status</p>
      </div>

      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded bg-obsidian-900 border border-obsidian-700 overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian-850 text-slate-400 font-mono">
              <tr>
                <th className="px-3 py-2.5">Tool</th>
                <th className="px-3 py-2.5">Provenance</th>
                <th className="px-3 py-2.5">Trust</th>
                <th className="px-3 py-2.5">Decision</th>
                <th className="px-3 py-2.5">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800">
              {actions.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => setSelected(a)}
                  className={`cursor-pointer hover:bg-obsidian-850 ${selected?.id === a.id ? 'bg-obsidian-800/80' : ''}`}
                >
                  <td className="px-3 py-2.5 font-mono text-cyan-300">{a.tool_name}</td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">{a.source_provenance}</td>
                  <td className="px-3 py-2.5 font-mono">{a.trust_score}</td>
                  <td className="px-3 py-2.5"><DecisionBadge decision={a.decision} /></td>
                  <td className="px-3 py-2.5 font-mono text-slate-400">{a.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="lg:col-span-5 rounded bg-obsidian-900 border border-obsidian-700 p-4 space-y-3 text-xs">
          {!selected ? (
            <div className="text-slate-500">Select an action record to inspect security reasoning.</div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-white">{selected.tool_name}</span>
                <div className="flex gap-2">
                  <RiskBadge risk={selected.risk_tier} />
                  <DecisionBadge decision={selected.decision} />
                </div>
              </div>
              <div>
                <div className="text-slate-400 text-[11px]">Original User Goal</div>
                <div className="p-2 mt-1 rounded bg-obsidian-950 border border-obsidian-800 text-slate-200">{selected.user_goal}</div>
              </div>
              <div>
                <div className="text-slate-400 text-[11px]">Proposed Action & Parameters</div>
                <div className="p-2 mt-1 rounded bg-obsidian-950 border border-obsidian-800 font-mono text-[11px] text-slate-300 overflow-x-auto">
                  <div>{selected.proposed_action}</div>
                  <pre className="mt-1 text-cyan-300">{JSON.stringify(selected.tool_input_parameters, null, 2)}</pre>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div className="p-2 rounded bg-obsidian-850 border border-obsidian-800">
                  Sanitizer Flag: <span className={selected.sanitizer_flag ? 'text-rose-400' : 'text-emerald-400'}>{String(selected.sanitizer_flag)}</span>
                </div>
                <div className="p-2 rounded bg-obsidian-850 border border-obsidian-800">
                  Goal Aligned: <span className={selected.verifier_alignment ? 'text-emerald-400' : 'text-rose-400'}>{String(selected.verifier_alignment)}</span>
                </div>
                <div className="p-2 rounded bg-obsidian-850 border border-obsidian-800">
                  Anomaly: <span className={selected.anomaly_detected ? 'text-amber-400' : 'text-emerald-400'}>{selected.anomaly_score}</span>
                </div>
                <div className="p-2 rounded bg-obsidian-850 border border-obsidian-800">
                  Tool Executed: <span className={selected.tool_executed ? 'text-cyan-300' : 'text-slate-400'}>{String(selected.tool_executed)}</span>
                </div>
              </div>
              <div>
                <div className="text-slate-400 text-[11px]">Explainable Decision Summary</div>
                <div className="p-2 mt-1 rounded bg-obsidian-950 border border-obsidian-800 text-slate-300 space-y-1.5">
                  <div>{selected.reasoning}</div>
                  {(selected as any).explanation_json?.reasons?.length > 0 && (
                    <ul className="list-disc pl-4 text-[11px] text-slate-400 space-y-0.5">
                      {(selected as any).explanation_json.reasons.map((r: string, idx: number) => (
                        <li key={idx}>{r}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
