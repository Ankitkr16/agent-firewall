import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../../services/api';
import { DecisionBadge, RiskBadge } from '../../components/Badges';
import { ActionRecordItem, SecurityEventItem, SecurityPolicy } from '../../types';

export const AttackDetectionPage: React.FC = () => {
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  useEffect(() => {
    api.get('/security/events', { params: { decision: 'BLOCK' } }).then((r) => setEvents(r.data.items || []));
  }, []);

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-white">Attack Detection Feed</h1>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800">
        {events.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No blocked attacks recorded yet.</div>
        ) : (
          events.map((e) => (
            <div key={e.id} className="p-4 text-xs space-y-1">
              <div className="flex items-center gap-2">
                <DecisionBadge decision={e.decision} />
                <RiskBadge risk={e.risk_tier} />
                <span className="font-mono text-rose-300">{e.attack_category || 'POLICY_VIOLATION'}</span>
                <span className="font-mono text-cyan-300">{e.tool_name}</span>
              </div>
              <div className="text-slate-200">{e.proposed_action}</div>
              <div className="text-slate-400">{e.reason}</div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

export const TrustAnalyticsPage: React.FC = () => {
  const [perf, setPerf] = useState<any>(null);
  useEffect(() => {
    api.get('/analytics/performance').then((r) => setPerf(r.data));
  }, []);

  if (!perf) return <div className="text-xs font-mono text-slate-400">Loading analytics...</div>;

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-semibold text-white">Trust, Latency & Defense-Layer Analytics</h1>
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700">
          <div className="text-xs font-semibold text-slate-300 mb-3">Trust Score Over Time</div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={perf.timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                <XAxis dataKey="tool" stroke="#94A3B8" fontSize={10} />
                <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E2D45', fontSize: 12 }} />
                <Line type="monotone" dataKey="trust_score" stroke="#06B6D4" strokeWidth={2} dot={{ r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700">
          <div className="text-xs font-semibold text-slate-300 mb-3">Defense-Layer Triggers</div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perf.defense_layer_contribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                <XAxis dataKey="layer" stroke="#94A3B8" fontSize={11} />
                <YAxis stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E2D45', fontSize: 12 }} />
                <Bar dataKey="triggers" fill="#3B82F6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
};

export const AnomalyMonitoringPage: React.FC = () => {
  const [actions, setActions] = useState<ActionRecordItem[]>([]);
  useEffect(() => {
    api.get('/security/actions').then((r) => setActions(r.data));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">ML Anomaly Monitoring (Isolation Forest)</h1>
        <p className="text-xs text-slate-400">Behavioral outlier scoring trained on synthetic baseline session patterns</p>
      </div>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian-850 text-slate-400 font-mono">
            <tr>
              <th className="px-4 py-2.5">Tool</th>
              <th className="px-4 py-2.5">Anomaly Score</th>
              <th className="px-4 py-2.5">Flagged</th>
              <th className="px-4 py-2.5">Explanation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-obsidian-800">
            {actions.map((a) => (
              <tr key={a.id}>
                <td className="px-4 py-2.5 font-mono text-cyan-300">{a.tool_name}</td>
                <td className="px-4 py-2.5 font-mono">{a.anomaly_score}</td>
                <td className="px-4 py-2.5 font-mono">
                  <span className={a.anomaly_detected ? 'text-rose-400' : 'text-emerald-400'}>
                    {a.anomaly_detected ? 'ANOMALY' : 'NORMAL'}
                  </span>
                </td>
                <td className="px-4 py-2.5 text-slate-300">{String((a.anomaly_details as any)?.anomaly_explanation || '')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const FingerprintsPage: React.FC = () => {
  const [data, setData] = useState<any>({ seed_fingerprints: [], backend: '' });
  useEffect(() => {
    api.get('/security/fingerprints').then((r) => setData(r.data));
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Attack Fingerprints (Vector Store)</h1>
          <p className="text-xs text-slate-400">Known semantic prompt-injection signatures indexed for similarity matching</p>
        </div>
        <span className="font-mono text-xs px-2.5 py-1 rounded bg-obsidian-900 border border-obsidian-700 text-cyan-300">
          Backend: {data.backend}
        </span>
      </div>
      <div className="grid md:grid-cols-2 gap-3">
        {data.seed_fingerprints?.map((fp: any) => (
          <div key={fp.attack_id} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-1.5 text-xs">
            <div className="flex items-center justify-between font-mono">
              <span className="text-cyan-300">{fp.attack_id}</span>
              <span className="text-rose-300">{fp.category} ({fp.severity})</span>
            </div>
            <div className="text-slate-300">{fp.description}</div>
            <div className="p-2 rounded bg-obsidian-950 border border-obsidian-800 font-mono text-[11px] text-slate-400">
              {fp.example_text}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export const PoliciesPage: React.FC = () => {
  const [policies, setPolicies] = useState<any[]>([]);
  const [allowThresh, setAllowThresh] = useState(70);
  const [flagThresh, setFlagThresh] = useState(40);
  const [hardBlock, setHardBlock] = useState('');
  const [allowedTools, setAllowedTools] = useState('');
  const [restrictedTools, setRestrictedTools] = useState('');
  const [destAllowlist, setDestAllowlist] = useState('');
  const [destDenylist, setDestDenylist] = useState('');
  const [maxCalls, setMaxCalls] = useState(20);
  const [blockSecret, setBlockSecret] = useState(true);
  const [flagPii, setFlagPii] = useState(true);
  const [msg, setMsg] = useState('');

  const load = () => {
    api.get('/security/policies').then((r) => {
      setPolicies(r.data);
      const active = r.data.find((p: any) => p.is_active) || r.data[0];
      if (active) {
        setAllowThresh(active.allow_threshold);
        setFlagThresh(active.flag_threshold);
        setHardBlock((active.hard_block_tools || []).join(', '));
        setAllowedTools((active.allowed_tools || []).join(', '));
        setRestrictedTools((active.restricted_tools || []).join(', '));
        setDestAllowlist((active.destination_allowlist || []).join(', '));
        setDestDenylist((active.destination_denylist || []).join(', '));
        setMaxCalls(active.max_tool_calls_per_session || 20);
        setBlockSecret(Boolean(active.dlp_rules_config?.block_on_secret ?? true));
        setFlagPii(Boolean(active.dlp_rules_config?.flag_on_pii ?? true));
      }
    });
  };

  useEffect(() => { load(); }, []);

  const saveActive = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    const active = policies.find((p) => p.is_active) || policies[0];
    if (!active) return;
    try {
      await api.put(`/security/policies/${active.id}`, {
        ...active,
        allow_threshold: Number(allowThresh),
        flag_threshold: Number(flagThresh),
        hard_block_tools: hardBlock.split(',').map((s) => s.trim()).filter(Boolean),
        allowed_tools: allowedTools.split(',').map((s) => s.trim()).filter(Boolean),
        restricted_tools: restrictedTools.split(',').map((s) => s.trim()).filter(Boolean),
        destination_allowlist: destAllowlist.split(',').map((s) => s.trim()).filter(Boolean),
        destination_denylist: destDenylist.split(',').map((s) => s.trim()).filter(Boolean),
        max_tool_calls_per_session: Number(maxCalls),
        dlp_rules_config: {
          block_on_secret: blockSecret,
          flag_on_pii: flagPii,
          block_untrusted_outbound_dlp: true,
        },
      });
      setMsg('Active security policy validated & updated.');
      load();
    } catch (err: any) {
      setMsg(err.response?.data?.detail || 'Policy validation failed');
    }
  };

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold text-white">Security Policies &amp; Deterministic Rules</h1>
      {msg && <div className="p-2.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}
      <form onSubmit={saveActive} className="p-5 rounded bg-obsidian-900 border border-obsidian-700 space-y-4 text-xs max-w-3xl">
        <div className="grid grid-cols-3 gap-4">
          <div>
            <label className="block text-slate-400 mb-1">ALLOW Trust Threshold</label>
            <input type="number" min={0} max={100} value={allowThresh} onChange={(e) => setAllowThresh(Number(e.target.value))} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">FLAG Trust Threshold</label>
            <input type="number" min={0} max={100} value={flagThresh} onChange={(e) => setFlagThresh(Number(e.target.value))} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Max Tool Calls / Session</label>
            <input type="number" min={1} max={500} value={maxCalls} onChange={(e) => setMaxCalls(Number(e.target.value))} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
          </div>
        </div>
        <div className="grid md:grid-cols-2 gap-4">
          <div>
            <label className="block text-slate-400 mb-1">Allowed Tools (blank = allow configured)</label>
            <input value={allowedTools} onChange={(e) => setAllowedTools(e.target.value)} placeholder="read_webpage, save_file" className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Restricted Tools (require approval if untrusted)</label>
            <input value={restrictedTools} onChange={(e) => setRestrictedTools(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Hard-Blocked Tools (never overridable)</label>
            <input value={hardBlock} onChange={(e) => setHardBlock(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Destination Allowlist</label>
            <input value={destAllowlist} onChange={(e) => setDestAllowlist(e.target.value)} placeholder="company.com, partner@trusted.com" className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white font-mono" />
          </div>
        </div>
        <div>
          <label className="block text-slate-400 mb-1">Destination Denylist</label>
          <input value={destDenylist} onChange={(e) => setDestDenylist(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white font-mono" />
        </div>
        <div className="flex flex-wrap gap-6 pt-1">
          <label className="flex items-center gap-2 text-slate-300">
            <input type="checkbox" checked={blockSecret} onChange={(e) => setBlockSecret(e.target.checked)} />
            Block RESTRICTED secrets/keys (DLP)
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            <input type="checkbox" checked={flagPii} onChange={(e) => setFlagPii(e.target.checked)} />
            Flag CONFIDENTIAL PII outbound (DLP)
          </label>
        </div>
        <button type="submit" className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">Validate &amp; Save Policy</button>
      </form>
    </div>
  );
};
