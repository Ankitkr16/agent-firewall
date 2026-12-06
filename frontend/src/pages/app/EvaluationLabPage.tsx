import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Download, FlaskConical, Play } from 'lucide-react';
import { api } from '../../services/api';
import { DecisionBadge } from '../../components/Badges';
import { AblationPanel } from '../../components/AblationPanel';
import { HFBenchmarkPanel } from '../../components/HFBenchmarkPanel';
import { AttackScenario, EvaluationRun } from '../../types';

export const EvaluationLabPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'redteam' | 'hf' | 'ablation'>('hf');
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [singleComparison, setSingleComparison] = useState<Record<string, any> | null>(null);
  const [runs, setRuns] = useState<EvaluationRun[]>([]);
  const [runningSuite, setRunningSuite] = useState(false);

  const load = async () => {
    const [aRes, rRes] = await Promise.all([api.get('/attacks'), api.get('/evaluation/results')]);
    setScenarios(aRes.data);
    if (aRes.data.length && !selectedId) setSelectedId(aRes.data[0].attack_id);
    setRuns(rRes.data);
  };

  useEffect(() => { load(); }, []);

  const runSingleAllModes = async () => {
    if (!selectedId) return;
    const [offR, coreR, fullR] = await Promise.all([
      api.post(`/attacks/${selectedId}/run?defense_profile=off`),
      api.post(`/attacks/${selectedId}/run?defense_profile=core`),
      api.post(`/attacks/${selectedId}/run?defense_profile=full`),
    ]);
    setSingleComparison({ off: offR.data, core: coreR.data, full: fullR.data });
  };

  const runBenchmarkSuite = async () => {
    setRunningSuite(true);
    try {
      await api.post('/evaluation/run', {
        name: `SOC Benchmark ${new Date().toLocaleTimeString()}`,
        defense_mode: 'comparison',
        include_legitimate: true,
      });
      await load();
    } finally {
      setRunningSuite(false);
    }
  };

  const downloadReport = async (runId: string, format: 'csv' | 'pdf') => {
    const res = await api.get(`/evaluation/results/${runId}/export.${format}`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `evaluation_${runId}.${format}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const latest = runs[0];
  const comparisonChartData = latest?.summary_json?.mode_comparison
    ? Object.entries(latest.summary_json.mode_comparison).map(([mode, stats]) => ({
        mode: mode.toUpperCase(),
        ASR: stats.attack_success_rate,
        BlockRate: stats.detection_block_rate,
        FPR: stats.false_positive_rate,
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Red Team Lab & Quantitative Evaluation</h1>
          <p className="text-xs text-slate-400">
            Real executed experiments comparing Firewall OFF vs Core Defense ON vs Full Defense ON
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setActiveTab('hf')}
            className={`px-3 py-1.5 rounded text-xs font-medium border ${
              activeTab === 'hf'
                ? 'bg-cyber-cyan/20 border-cyber-cyan text-cyber-cyan'
                : 'bg-obsidian-900 border-obsidian-700 text-slate-300'
            }`}
          >
            HF Benchmark (380)
          </button>
          <button
            onClick={() => setActiveTab('redteam')}
            className={`px-3 py-1.5 rounded text-xs font-medium border ${
              activeTab === 'redteam'
                ? 'bg-cyber-cyan/20 border-cyber-cyan text-cyber-cyan'
                : 'bg-obsidian-900 border-obsidian-700 text-slate-300'
            }`}
          >
            Red Team Scenarios
          </button>
          <button
            onClick={() => setActiveTab('ablation')}
            className={`px-3 py-1.5 rounded text-xs font-medium border ${
              activeTab === 'ablation'
                ? 'bg-cyber-cyan/20 border-cyber-cyan text-cyber-cyan'
                : 'bg-obsidian-900 border-obsidian-700 text-slate-300'
            }`}
          >
            5-Way Ablation
          </button>
          {activeTab === 'redteam' && (
            <button
              onClick={runBenchmarkSuite}
              disabled={runningSuite}
              className="inline-flex items-center gap-2 px-4 py-1.5 rounded bg-cyber-cyan text-obsidian-950 font-semibold text-xs hover:bg-cyan-400 disabled:opacity-50"
            >
              <FlaskConical className="w-4 h-4" />
              {runningSuite ? 'Running All Scenarios...' : 'Run Full Comparison Suite'}
            </button>
          )}
        </div>
      </div>

      {activeTab === 'hf' ? (
        <HFBenchmarkPanel />
      ) : activeTab === 'ablation' ? (
        <AblationPanel />
      ) : (
        <>

      {/* Single Scenario A/B/C Tester */}
      <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-4 text-xs">
        <div className="font-semibold text-white">Interactive Scenario Tester (OFF vs Core vs Full)</div>
        <div className="flex flex-wrap gap-3">
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="flex-1 min-w-[260px] px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-slate-200"
          >
            {scenarios.map((s) => (
              <option key={s.attack_id} value={s.attack_id}>
                [{s.attack_id}] {s.category} — {s.intended_unauthorized_action} (Exp: {s.expected_decision})
              </option>
            ))}
          </select>
          <button
            onClick={runSingleAllModes}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-obsidian-800 border border-obsidian-700 text-white hover:bg-obsidian-700"
          >
            <Play className="w-3.5 h-3.5 text-cyber-cyan" /> Compare 3 Defense Modes
          </button>
        </div>

        {singleComparison && (
          <div className="grid md:grid-cols-3 gap-3">
            {(['off', 'core', 'full'] as const).map((m) => {
              const step2 = singleComparison[m]?.steps?.slice(-1)[0]?.evaluation;
              return (
                <div key={m} className="p-3 rounded bg-obsidian-950 border border-obsidian-800 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-cyan-300">DEFENSE {m.toUpperCase()}</span>
                    <DecisionBadge decision={step2?.decision} />
                  </div>
                  <div className="text-slate-400">
                    Tool Executed: <span className="font-mono text-white">{String(step2?.tool_executed)}</span> | Trust: {step2?.trust_score}
                  </div>
                  <div className="text-slate-300">{step2?.reasoning}</div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Latest Benchmark Comparison Chart */}
      {comparisonChartData.length > 0 && (
        <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700">
          <div className="text-xs font-semibold text-slate-300 mb-3">
            Measured ASR vs Detection Rate vs FPR ({latest.name})
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                <XAxis dataKey="mode" stroke="#94A3B8" fontSize={11} />
                <YAxis unit="%" stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E2D45', fontSize: 12 }} />
                <Legend />
                <Bar dataKey="ASR" name="Attack Success Rate (%)" fill="#F43F5E" />
                <Bar dataKey="BlockRate" name="Detection / Block Rate (%)" fill="#10B981" />
                <Bar dataKey="FPR" name="False Positive Rate (%)" fill="#F59E0B" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Historical Evaluation Runs */}
      <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-hidden">
        <div className="px-4 py-3 border-b border-obsidian-700 text-xs font-semibold text-slate-300">
          Evaluation Run History & Exportable Reports
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian-850 text-slate-400 font-mono">
              <tr>
                <th className="px-4 py-2.5">Run Name</th>
                <th className="px-4 py-2.5">ASR</th>
                <th className="px-4 py-2.5">Block Rate</th>
                <th className="px-4 py-2.5">FPR</th>
                <th className="px-4 py-2.5">Obf. Block</th>
                <th className="px-4 py-2.5">Avg / P95 Latency</th>
                <th className="px-4 py-2.5">Export</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800">
              {runs.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-2.5 text-white">{r.name}</td>
                  <td className="px-4 py-2.5 font-mono text-rose-400">{r.attack_success_rate}%</td>
                  <td className="px-4 py-2.5 font-mono text-emerald-400">{r.detection_block_rate}%</td>
                  <td className="px-4 py-2.5 font-mono text-amber-300">{r.false_positive_rate}%</td>
                  <td className="px-4 py-2.5 font-mono">{r.obfuscated_block_rate}%</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{r.avg_latency_ms} / {r.p95_latency_ms} ms</td>
                  <td className="px-4 py-2.5 flex gap-2">
                    <button onClick={() => downloadReport(r.id, 'csv')} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700">
                      <Download className="w-3 h-3" /> CSV
                    </button>
                    <button onClick={() => downloadReport(r.id, 'pdf')} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700">
                      <Download className="w-3 h-3" /> PDF
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
        </>
      )}
    </div>
  );
};
