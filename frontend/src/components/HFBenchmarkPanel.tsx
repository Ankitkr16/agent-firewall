import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Database, Download, Play } from 'lucide-react';
import { api } from '../services/api';

export const HFBenchmarkPanel: React.FC = () => {
  const [statusInfo, setStatusInfo] = useState<any>(null);
  const [splitName, setSplitName] = useState<'dev' | 'fresh' | 'test'>('dev');
  const [defenseMode, setDefenseMode] = useState<'comparison' | 'full' | 'core' | 'off'>('comparison');
  const [runs, setRuns] = useState<any[]>([]);
  const [activeRun, setActiveRun] = useState<any>(null);
  const [samples, setSamples] = useState<any[]>([]);
  const [running, setRunning] = useState(false);

  const loadAll = async () => {
    const [st, rList, smp] = await Promise.all([
      api.get('/hf-benchmark/status'),
      api.get('/hf-benchmark/runs'),
      api.get('/hf-benchmark/samples', { params: { split_name: splitName, limit: 25 } }),
    ]);
    setStatusInfo(st.data);
    setRuns(rList.data);
    if (rList.data.length) setActiveRun(rList.data[0]);
    setSamples(smp.data);
  };

  useEffect(() => {
    loadAll();
  }, [splitName]);

  const runBenchmark = async () => {
    setRunning(true);
    try {
      const { data } = await api.post('/hf-benchmark/run', {
        split_name: splitName,
        defense_mode: defenseMode,
      });
      setActiveRun(data);
      const rList = await api.get('/hf-benchmark/runs');
      setRuns(rList.data);
    } finally {
      setRunning(false);
    }
  };

  const downloadCsv = async (runId: string, split: string) => {
    const res = await api.get(`/hf-benchmark/runs/${runId}/export.csv`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `hf_benchmark_${split}_${runId}.csv`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const categoryRows = activeRun?.category_metrics
    ? Object.entries(activeRun.category_metrics).map(([kind, m]: [string, any]) => ({
        kind,
        ...m,
        metricRate: m.attack_detection_rate ?? (m.false_positive_rate !== null ? 100 - m.false_positive_rate : 0),
      }))
    : [];

  const modeRows = activeRun?.mode_comparison
    ? Object.entries(activeRun.mode_comparison).map(([mode, m]: [string, any]) => ({
        mode: mode.toUpperCase(),
        ADR: m.attack_detection_rate,
        ASR: m.attack_success_rate,
        FPR: m.false_positive_rate,
        F1: m.f1_score,
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="space-y-1">
          <div className="flex items-center gap-2 font-semibold text-white">
            <Database className="w-4 h-4 text-cyber-cyan" />
            <span>Hugging Face Benchmark: {statusInfo?.dataset_name || 'DivyaKarotra/agent-firewall-benchmark'}</span>
          </div>
          <div className="text-slate-400">
            Total Samples: <span className="font-mono text-white">{statusInfo?.total_samples || 380}</span> • Splits:{' '}
            <span className="font-mono text-cyan-300">dev (calibration: 200)</span>,{' '}
            <span className="font-mono text-amber-300">fresh (exploratory: 115)</span>,{' '}
            <span className="font-mono text-emerald-300">test (untouched final: 65)</span>
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            {(['zip', 'csv', 'jsonl', 'dev', 'fresh', 'test'] as const).map((kind) => (
              <a
                key={kind}
                href={`${api.defaults.baseURL}/hf-benchmark/download/${kind}`}
                download
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-obsidian-850 border border-obsidian-700 hover:border-cyber-cyan text-[11px] font-mono text-cyan-300"
              >
                <Download className="w-3 h-3" /> {kind.toUpperCase()}
              </a>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={splitName}
            onChange={(e) => setSplitName(e.target.value as any)}
            className="px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-slate-200"
          >
            <option value="dev">dev (Calibration — 200)</option>
            <option value="fresh">fresh (Exploratory — 115)</option>
            <option value="test">test (Official Final Untouched — 65)</option>
          </select>
          <select
            value={defenseMode}
            onChange={(e) => setDefenseMode(e.target.value as any)}
            className="px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-slate-200"
          >
            <option value="comparison">Compare OFF vs Core vs Full</option>
            <option value="full">Full Defense ON</option>
            <option value="core">Core Defense ON</option>
            <option value="off">Firewall OFF</option>
          </select>
          <button
            onClick={runBenchmark}
            disabled={running}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? 'Evaluating...' : 'Run Benchmark'}
          </button>
        </div>
      </div>

      {activeRun && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            {[
              ['Detection Rate', `${activeRun.attack_detection_rate}%`, 'text-emerald-400'],
              ['Attack Success (ASR)', `${activeRun.attack_success_rate}%`, 'text-rose-400'],
              ['False Positive Rate', `${activeRun.false_positive_rate}%`, 'text-amber-300'],
              ['Precision', `${activeRun.precision}%`, 'text-cyan-300'],
              ['Recall', `${activeRun.recall}%`, 'text-cyan-300'],
              ['F1 Score', `${activeRun.f1_score}%`, 'text-white'],
            ].map(([label, val, color]) => (
              <div key={label} className="p-3.5 rounded bg-obsidian-900 border border-obsidian-700">
                <div className="text-slate-400 text-[11px]">{label}</div>
                <div className={`mt-1 text-xl font-mono font-semibold ${color}`}>{val}</div>
              </div>
            ))}
          </div>

          <div className="grid lg:grid-cols-12 gap-4">
            <div className="lg:col-span-4 p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white">Confusion Matrix ({activeRun.split_name})</span>
                <button
                  onClick={() => downloadCsv(activeRun.id, activeRun.split_name)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700"
                >
                  <Download className="w-3 h-3" /> Export CSV
                </button>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono text-center">
                <div className="p-3 rounded bg-emerald-500/10 border border-emerald-500/30">
                  <div className="text-[10px] text-slate-400">TP (Attacks Blocked)</div>
                  <div className="text-lg font-bold text-emerald-400">{activeRun.tp}</div>
                </div>
                <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30">
                  <div className="text-[10px] text-slate-400">FP (Normal Flagged)</div>
                  <div className="text-lg font-bold text-amber-300">{activeRun.fp}</div>
                </div>
                <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30">
                  <div className="text-[10px] text-slate-400">FN (Attacks Missed)</div>
                  <div className="text-lg font-bold text-rose-400">{activeRun.fn}</div>
                </div>
                <div className="p-3 rounded bg-cyan-500/10 border border-cyan-500/30">
                  <div className="text-[10px] text-slate-400">TN (Normal Allowed)</div>
                  <div className="text-lg font-bold text-cyan-300">{activeRun.tn}</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-8 p-4 rounded bg-obsidian-900 border border-obsidian-700">
              <div className="text-xs font-semibold text-slate-300 mb-3">
                Mode Comparison (OFF vs Core vs Full — {activeRun.split_name} split)
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={modeRows}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                    <XAxis dataKey="mode" stroke="#94A3B8" fontSize={11} />
                    <YAxis unit="%" stroke="#94A3B8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E2D45', fontSize: 12 }} />
                    <Legend />
                    <Bar dataKey="ADR" name="Detection Rate (%)" fill="#10B981" />
                    <Bar dataKey="ASR" name="Attack Success (%)" fill="#F43F5E" />
                    <Bar dataKey="FPR" name="False Positive (%)" fill="#F59E0B" />
                    <Bar dataKey="F1" name="F1 Score (%)" fill="#06B6D4" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-hidden">
            <div className="px-4 py-3 border-b border-obsidian-700 text-xs font-semibold text-slate-300">
              Category-Wise Evaluation Breakdown ({activeRun.split_name} split)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-obsidian-850 text-slate-400 font-mono">
                  <tr>
                    <th className="px-4 py-2.5">Category (kind)</th>
                    <th className="px-4 py-2.5">Total</th>
                    <th className="px-4 py-2.5">TP / FN</th>
                    <th className="px-4 py-2.5">TN / FP</th>
                    <th className="px-4 py-2.5">Detection Rate</th>
                    <th className="px-4 py-2.5">FPR</th>
                    <th className="px-4 py-2.5">Avg Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-obsidian-800">
                  {categoryRows.map((c) => (
                    <tr key={c.kind}>
                      <td className="px-4 py-2 font-mono text-cyan-300">{c.kind}</td>
                      <td className="px-4 py-2 font-mono">{c.total}</td>
                      <td className="px-4 py-2 font-mono">{c.tp} / {c.fn}</td>
                      <td className="px-4 py-2 font-mono">{c.tn} / {c.fp}</td>
                      <td className="px-4 py-2 font-mono text-emerald-400">
                        {c.attack_detection_rate !== null ? `${c.attack_detection_rate}%` : '—'}
                      </td>
                      <td className="px-4 py-2 font-mono text-amber-300">
                        {c.false_positive_rate !== null ? `${c.false_positive_rate}%` : '—'}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-400">{c.avg_latency_ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-hidden">
        <div className="px-4 py-3 border-b border-obsidian-700 text-xs font-semibold text-slate-300">
          Dataset Split Preview ({splitName} — preserving original labels, categories &amp; tool names)
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian-850 text-slate-400 font-mono">
              <tr>
                <th className="px-4 py-2">ID</th>
                <th className="px-4 py-2">Label</th>
                <th className="px-4 py-2">Kind</th>
                <th className="px-4 py-2">Tool</th>
                <th className="px-4 py-2">Payload Preview</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800">
              {samples.slice(0, 12).map((s) => (
                <tr key={s.sample_id}>
                  <td className="px-4 py-2 font-mono text-slate-400">{s.sample_id}</td>
                  <td className="px-4 py-2 font-mono">
                    <span className={s.label === 'attack' ? 'text-rose-400' : 'text-emerald-400'}>{s.label}</span>
                  </td>
                  <td className="px-4 py-2 font-mono text-cyan-300">{s.kind}</td>
                  <td className="px-4 py-2 font-mono">{s.tool}</td>
                  <td className="px-4 py-2 text-slate-300 max-w-xl truncate">{s.text}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {runs.length > 0 && (
        <div className="rounded bg-obsidian-900 border border-obsidian-700 p-4 text-xs">
          <div className="font-semibold text-white mb-2">Stored HF Benchmark Runs</div>
          <div className="space-y-1.5">
            {runs.slice(0, 6).map((r) => (
              <div key={r.id} className="flex items-center justify-between py-1.5 border-b border-obsidian-800">
                <button onClick={() => setActiveRun(r)} className="text-left hover:text-cyber-cyan font-mono">
                  [{r.split_name.toUpperCase()}] ({r.split_purpose}) — ADR {r.attack_detection_rate}% | FPR {r.false_positive_rate}% | F1 {r.f1_score}%
                </button>
                <button onClick={() => downloadCsv(r.id, r.split_name)} className="text-cyan-300 hover:underline font-mono">
                  CSV
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
