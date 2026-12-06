import React, { useEffect, useState } from 'react';
import { Check, X } from 'lucide-react';
import { api } from '../../services/api';
import { RiskBadge } from '../../components/Badges';
import { ApprovalRequestItem } from '../../types';

export const ApprovalsPage: React.FC = () => {
  const [approvals, setApprovals] = useState<ApprovalRequestItem[]>([]);
  const [comments, setComments] = useState<Record<string, string>>({});
  const [message, setMessage] = useState('');

  const load = () => api.get('/security/approvals').then((r) => setApprovals(r.data));

  useEffect(() => {
    load();
  }, []);

  const resolve = async (item: ApprovalRequestItem, action: 'APPROVE' | 'REJECT') => {
    setMessage('');
    try {
      await api.post(`/security/approvals/${item.id}/resolve`, {
        action,
        comment: comments[item.id] || '',
        nonce: item.nonce,
        action_hash: (item as any).action_hash || undefined,
      });
      setMessage(`Request ${action === 'APPROVE' ? 'approved and executed' : 'rejected and blocked'}.`);
      load();
    } catch (err: any) {
      setMessage(err.response?.data?.detail || 'Failed to resolve approval');
    }
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-white">Human-in-the-Loop Approval Queue</h1>
        <p className="text-xs text-slate-400">Flagged actions paused prior to tool execution with anti-replay nonces and expiration</p>
      </div>

      {message && (
        <div className="p-2.5 rounded bg-cyber-cyan/15 border border-cyber-cyan/30 text-xs text-cyan-300">{message}</div>
      )}

      <div className="space-y-3">
        {approvals.length === 0 ? (
          <div className="p-8 rounded bg-obsidian-900 border border-obsidian-700 text-center text-xs text-slate-500">
            No pending or historical approval requests.
          </div>
        ) : (
          approvals.map((item) => (
            <div key={item.id} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded font-mono font-semibold border ${
                    item.status === 'PENDING'
                      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                      : item.status === 'APPROVED'
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                      : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                  }`}>
                    {item.status}
                  </span>
                  <span className="font-mono text-cyan-300">{item.action_details?.tool_name}</span>
                  <RiskBadge risk={item.action_details?.risk_tier} />
                  <span className="font-mono text-slate-400">Trust: {item.action_details?.trust_score}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  Expires: {new Date(item.expires_at).toLocaleString()}
                </span>
              </div>

              <div className="grid md:grid-cols-2 gap-3">
                <div className="p-2.5 rounded bg-obsidian-950 border border-obsidian-800">
                  <div className="text-[11px] text-slate-500">Original User Goal</div>
                  <div className="text-slate-200 mt-0.5">{item.action_details?.user_goal}</div>
                </div>
                <div className="p-2.5 rounded bg-obsidian-950 border border-obsidian-800">
                  <div className="text-[11px] text-slate-500">Proposed Action ({item.action_details?.source_provenance})</div>
                  <div className="text-slate-200 mt-0.5">{item.action_details?.proposed_action}</div>
                </div>
              </div>

              <div className="text-slate-400">Reason: {item.reason_for_flag}</div>

              {item.status === 'PENDING' && (
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <input
                    value={comments[item.id] || ''}
                    onChange={(e) => setComments({ ...comments, [item.id]: e.target.value })}
                    placeholder="Analyst review comment..."
                    className="flex-1 min-w-[200px] px-3 py-1.5 rounded bg-obsidian-950 border border-obsidian-700 text-white"
                  />
                  <button
                    onClick={() => resolve(item, 'APPROVE')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30"
                  >
                    <Check className="w-3.5 h-3.5" /> Approve & Execute
                  </button>
                  <button
                    onClick={() => resolve(item, 'REJECT')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30"
                  >
                    <X className="w-3.5 h-3.5" /> Reject & Block
                  </button>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
};
