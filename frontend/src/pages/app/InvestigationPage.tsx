import React, { useEffect, useState } from 'react';
import { Play, Search } from 'lucide-react';
import { api } from '../../services/api';
import { DecisionBadge, RiskBadge } from '../../components/Badges';

export const InvestigationPage: React.FC = () => {
  const [sessions, setSessions] = useState<any[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [detail, setDetail] = useState<any>(null);
  const [replayParams, setReplayParams] = useState<Record<string, string>>({});
  const [replayProfile, setReplayProfile] = useState('full');
  const [replayOutput, setReplayOutput] = useState<any>(null);

  useEffect(() => {
    api.get('/investigation/sessions').then((r) => {
      setSessions(r.data);
      if (r.data.length) setSelectedSessionId(r.data[0].session_id);
    });
  }, []);

  useEffect(() => {
    if (!selectedSessionId) return;
    api.get(`/investigation/sessions/${selectedSessionId}`).then((r) => {
      setDetail(r.data);
      const initParams: Record<string, string> = {};
      (r.data.timeline || []).forEach((t: any) => {
        initParams[t.action_record_id] = JSON.stringify(t.tool_input_parameters || {}, null, 2);
      });
      setReplayParams(initParams);
      setReplayOutput(null);
    });
  }, [selectedSessionId]);

  const runControlledReplay = async (actionId: string) => {
    let parsedParams: any = undefined;
    try {
      parsedParams = JSON.parse(replayParams[actionId] || '{}');
    } catch {
      parsedParams = undefined;
    }
    const { data } = await api.post(`/investigation/sessions/${selectedSessionId}/replay`, {
      action_record_id: actionId,
      modified_parameters: parsedParams,
      defense_profile: replayProfile,
    });
    setReplayOutput(data);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Security Investigation &amp; Controlled Mock Replay</h1>
        <p className="text-xs text-slate-400">
          Inspect past agent sessions, trace provenance lineage, compare parameters, and replay safely via mock tools only
        </p>
      </div>

      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800 max-h-[620px] overflow-y-auto">
          <div className="px-4 py-2.5 bg-obsidian-850 text-xs font-semibold text-slate-300 flex items-center gap-2">
            <Search className="w-3.5 h-3.5 text-cyber-cyan" /> Agent Sessions
          </div>
          {sessions.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 text-center">No sessions recorded yet.</div>
          ) : (
            sessions.map((s) => (
              <div
                key={s.session_id}
                onClick={() => setSelectedSessionId(s.session_id)}
                className={`p-3.5 cursor-pointer text-xs space-y-1 ${
                  selectedSessionId === s.session_id ? 'bg-obsidian-800/80' : 'hover:bg-obsidian-850'
                }`}
              >
                <div className="font-mono text-cyan-300 truncate">{s.session_id}</div>
                <div className="text-slate-200 truncate">{s.user_goal}</div>
                <div className="text-[11px] font-mono text-slate-400">
                  Actions: {s.action_count} • Blocked: {s.blocked_count} • Flagged: {s.flagged_count}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="lg:col-span-8 space-y-4 text-xs">
          {!detail ? (
            <div className="p-6 rounded bg-obsidian-900 border border-obsidian-700 text-slate-500">
              Select a session to investigate.
            </div>
          ) : (
            <>
              <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">Session Goal: {detail.user_goal}</div>
                  <select
                    value={replayProfile}
                    onChange={(e) => setReplayProfile(e.target.value)}
                    className="px-2.5 py-1 rounded bg-obsidian-950 border border-obsidian-700 text-slate-200"
                  >
                    <option value="full">Replay with Full Defense</option>
                    <option value="core">Replay with Core Defense</option>
                    <option value="off">Replay with Firewall OFF</option>
                  </select>
                </div>
                <div className="font-mono text-[11px] text-slate-400">
                  Provenance Lineage Entries: {detail.provenance_lineage?.length || 0}
                </div>
              </div>

              {detail.timeline?.map((step: any, idx: number) => (
                <div key={step.action_record_id} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-slate-400">#{idx + 1}</span>
                      <span className="font-mono text-cyan-300 font-semibold">{step.tool_name}</span>
                      <RiskBadge risk={step.risk_tier} />
                      <DecisionBadge decision={step.decision} />
                    </div>
                    <button
                      onClick={() => runControlledReplay(step.action_record_id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700 text-white"
                    >
                      <Play className="w-3 h-3 text-cyber-cyan" /> Mock Replay
                    </button>
                  </div>

                  <div className="text-slate-300">{step.proposed_action}</div>
                  {step.explanation?.reasons?.length > 0 && (
                    <ul className="list-disc pl-4 text-slate-400 space-y-0.5">
                      {step.explanation.reasons.map((r: string, i: number) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  )}

                  <div>
                    <div className="text-[11px] text-slate-500 mb-1">Parameters (editable for safe mock replay)</div>
                    <textarea
                      rows={3}
                      value={replayParams[step.action_record_id] || '{}'}
                      onChange={(e) => setReplayParams({ ...replayParams, [step.action_record_id]: e.target.value })}
                      className="w-full p-2 rounded bg-obsidian-950 border border-obsidian-800 font-mono text-[11px] text-cyan-200"
                    />
                  </div>
                </div>
              ))}

              {replayOutput && (
                <div className="p-4 rounded bg-obsidian-900 border border-cyber-cyan/40 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-cyber-cyan">Controlled Mock Replay Result</span>
                    <DecisionBadge decision={replayOutput.evaluation.decision} />
                  </div>
                  <div className="text-slate-300">{replayOutput.evaluation.reasoning}</div>
                  <div className="font-mono text-[11px] text-slate-400">
                    Params Modified: {String(replayOutput.parameters_modified)} | Tool Executed (Mock):{' '}
                    {String(replayOutput.evaluation.tool_executed)}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
