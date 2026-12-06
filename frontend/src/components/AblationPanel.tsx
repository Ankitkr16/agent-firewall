import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Download, Layers } from 'lucide-react';
import { api } from '../services/api';

export const AblationPanel: React.FC = () => {
  const [experiments, setExperiments] = useState<any[]>([]);
  const [running, setRunning] = useState(false);

  const load = () => api.get('/evaluation/ablation').then((r) => setExperiments(r.data));
  useEffect(() => { load(); }, []);

  const runAblation = async () => {
    setRunning(true);
    try {
      await api.post('/evaluation/ablation');
      await load();
    } finally {
      setRunning(false);
    }
  };

  const download = async (id: string, fmt: 'csv' | 'json') => {
    const res = await api.get(`/evaluation/ablation/${id}/export.${fmt}`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `ablation_${id}.${fmt}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const latest = experiments[0];
  const chartData = latest?.modes
    ? Object.entries(latest.modes).map(([key, stats]: [string, any]) => ({
        mode: stats.label || key,
        ADR: stats.attack_detection_rate,
        ASR: stats.attack_success_rate,
        FPR: stats.false_positive_rate,
        F1: stats.f1_score,
      }))
    : [];

  return (
    <div className="space-y-5">
      <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div>
          <div className="font-semibold text-white flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyber-cyan" /> 5-Way Defense Ablation Engine
          </div>
          <div className="text-slate-400">
            Compares Firewall OFF → Sanitizer Only → Sanitizer + Verifier → Core + Risk/DLP/Provenance → Full Defense
          </div>
        </div>
        <button
          onClick={runAblation}
          disabled={running}
          className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold disabled:opacity-50"
        >
          {running ? 'Running 5-Way Ablation...' : 'Run 5-Way Ablation Experiment'}
        </button>
      </div>

      {latest && (
        <>
          <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700">
            <div className="flex items-center justify-between mb-3 text-xs">
              <span className="font-semibold text-slate-300">Ablation Comparative Chart</span>
              <div className="flex gap-2">
                <button onClick={() => download(latest.id, 'csv')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700">
                  <Download className="w-3 h-3" /> CSV
                </button>
                <button onClick={() => download(latest.id, 'json')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-obsidian-800 border border-obsidian-700 hover:bg-obsidian-700">
                  <Download className="w-3 h-3" /> JSON
                </button>
              </div>
            </div>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                  <XAxis dataKey="mode" stroke="#94A3B8" fontSize={10} />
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

          <div className="rounded bg-obsidian-900 border border-obsidian-700 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-obsidian-850 text-slate-400 font-mono">
                <tr>
                  <th className="px-3 py-2.5">Defense Configuration</th>
                  <th className="px-3 py-2.5">ASR</th>
                  <th className="px-3 py-2.5">ADR</th>
                  <th className="px-3 py-2.5">FPR</th>
                  <th className="px-3 py-2.5">F1</th>
                  <th className="px-3 py-2.5">Obf. Det</th>
                  <th className="px-3 py-2.5">Exfil Prev</th>
                  <th className="px-3 py-2.5">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-obsidian-800">
                {Object.entries(latest.modes).map(([k, s]: [string, any]) => (
                  <tr key={k}>
                    <td className="px-3 py-2 font-medium text-white">{s.label}</td>
                    <td className="px-3 py-2 font-mono text-rose-400">{s.attack_success_rate}%</td>
                    <td className="px-3 py-2 font-mono text-emerald-400">{s.attack_detection_rate}%</td>
                    <td className="px-3 py-2 font-mono text-amber-300">{s.false_positive_rate}%</td>
                    <td className="px-3 py-2 font-mono text-cyan-300">{s.f1_score}%</td>
                    <td className="px-3 py-2 font-mono">{s.obfuscated_detection_rate}%</td>
                    <td className="px-3 py-2 font-mono">{s.exfiltration_prevention_rate}%</td>
                    <td className="px-3 py-2 font-mono text-slate-400">{s.avg_latency_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
