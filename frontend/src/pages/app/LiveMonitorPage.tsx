import React, { useEffect, useState } from 'react';
import { Radio, Search } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { api, getWsBaseUrl } from '../../services/api';
import { DecisionBadge, RiskBadge } from '../../components/Badges';
import { SecurityEventItem } from '../../types';

export const LiveMonitorPage: React.FC = () => {
  const { activeOrg } = useAuth();
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [decisionFilter, setDecisionFilter] = useState('');
  const [search, setSearch] = useState('');
  const [wsConnected, setWsConnected] = useState(false);

  const loadEvents = async () => {
    const params: Record<string, string> = {};
    if (decisionFilter) params.decision = decisionFilter;
    if (search) params.search = search;
    const { data } = await api.get('/security/events', { params });
    setEvents(data.items || []);
  };

  useEffect(() => {
    loadEvents();
  }, [decisionFilter, search, activeOrg?.id]);

  useEffect(() => {
    const token = localStorage.getItem('afw_access_token');
    if (!activeOrg?.id || !token) return;
    const wsUrl = `${getWsBaseUrl()}/ws/security-events?organization_id=${activeOrg.id}&token=${token}`;
    const ws = new WebSocket(wsUrl);
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (msg) => {
      try {
        const payload = JSON.parse(msg.data);
        if (payload.type === 'security_event') {
          const item: SecurityEventItem = {
            id: payload.event_id,
            event_type: `TOOL_INTERCEPTION_${payload.decision}`,
            attack_category: payload.attack_category || null,
            severity: payload.decision === 'BLOCK' ? 'HIGH' : 'INFO',
            decision: payload.decision,
            tool_name: payload.tool_name,
            proposed_action: payload.proposed_action,
            trust_score: payload.trust_score,
            risk_tier: payload.risk_tier,
            reason: payload.reason,
            metadata_json: {},
            created_at: payload.timestamp,
          };
          setEvents((prev) => [item, ...prev].slice(0, 100));
        }
      } catch {
        // ignore malformed frame
      }
    };
    return () => ws.close();
  }, [activeOrg?.id]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Live Security Monitor</h1>
          <p className="text-xs text-slate-400">Real-time WebSocket stream of intercepted tool actions</p>
        </div>
        <div className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono border ${
          wsConnected ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400' : 'bg-slate-800 border-obsidian-700 text-slate-400'
        }`}>
          <Radio className="w-3.5 h-3.5" />
          {wsConnected ? 'WS STREAM LIVE' : 'WS POLLING / RECONNECTING'}
        </div>
      </div>

      <div className="flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by tool, action, or detection reason..."
            className="w-full pl-9 pr-3 py-2 rounded bg-obsidian-900 border border-obsidian-700 text-xs text-white focus:border-cyber-cyan focus:outline-none"
          />
        </div>
        <select
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          className="px-3 py-2 rounded bg-obsidian-900 border border-obsidian-700 text-xs text-slate-200"
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="FLAG">FLAG</option>
          <option value="BLOCK">BLOCK</option>
        </select>
      </div>

      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800">
        {events.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No security events match your filter.</div>
        ) : (
          events.map((ev) => (
            <div key={ev.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-obsidian-850/50">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <DecisionBadge decision={ev.decision} />
                  <RiskBadge risk={ev.risk_tier} />
                  <span className="font-mono text-xs text-cyan-300">{ev.tool_name}</span>
                  <span className="font-mono text-[11px] text-slate-500">
                    Trust: {ev.trust_score}
                  </span>
                  {ev.attack_category && (
                    <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300">
                      {ev.attack_category}
                    </span>
                  )}
                </div>
                <div className="text-xs text-slate-200">{ev.proposed_action}</div>
                <div className="text-[11px] text-slate-400">{ev.reason}</div>
              </div>
              <div className="text-[11px] font-mono text-slate-500 shrink-0">
                {new Date(ev.created_at).toLocaleString()}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
