import React from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bot,
  Building2,
  CheckSquare,
  FileSearch,
  Fingerprint,
  FlaskConical,
  FolderKanban,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  ScrollText,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  UserCircle,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const navGroups = [
  {
    label: 'Command Center',
    items: [
      { to: '/app', label: 'Overview', icon: LayoutDashboard, end: true },
      { to: '/app/live-monitor', label: 'Live Monitor', icon: Activity },
      { to: '/app/approvals', label: 'Approval Queue', icon: CheckSquare },
      { to: '/app/actions', label: 'Action Logs', icon: FileSearch },
    ],
  },
  {
    label: 'Security & ML',
    items: [
      { to: '/app/authorization', label: 'Risk & Auth Center', icon: ShieldCheck },
      { to: '/app/dlp', label: 'DLP Monitor', icon: Lock },
      { to: '/app/provenance', label: 'Provenance & Taint', icon: Network },
      { to: '/app/multistep', label: 'Multi-Step Timeline', icon: AlertTriangle },
      { to: '/app/investigation', label: 'Replay & Investigate', icon: Search },
      { to: '/app/attacks-detected', label: 'Attack Detection', icon: ShieldAlert },
      { to: '/app/analytics', label: 'Trust & Analytics', icon: BarChart3 },
      { to: '/app/anomalies', label: 'Anomaly Monitor', icon: AlertTriangle },
      { to: '/app/fingerprints', label: 'Fingerprints', icon: Fingerprint },
      { to: '/app/policies', label: 'Policies & Rules', icon: Sliders },
    ],
  },
  {
    label: 'Platform & Red Team',
    items: [
      { to: '/app/agents', label: 'Agents', icon: Bot },
      { to: '/app/projects', label: 'Projects', icon: FolderKanban },
      { to: '/app/evaluation', label: 'Red Team & Eval', icon: FlaskConical },
      { to: '/app/integrations', label: 'API Keys & LLM', icon: KeyRound },
    ],
  },
  {
    label: 'Governance',
    items: [
      { to: '/app/team', label: 'Team & RBAC', icon: Users },
      { to: '/app/audit-logs', label: 'Audit Logs', icon: ScrollText },
      { to: '/app/org-settings', label: 'Org Settings', icon: Settings },
      { to: '/app/profile', label: 'User Profile', icon: UserCircle },
    ],
  },
];

export const DashboardLayout: React.FC = () => {
  const { user, organizations, activeOrg, setActiveOrgById, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen flex bg-obsidian-950 text-slate-200">
      <aside className="w-64 shrink-0 border-r border-obsidian-700 bg-obsidian-900 flex flex-col">
        <div className="h-14 px-4 flex items-center gap-2.5 border-b border-obsidian-700">
          <Shield className="w-5 h-5 text-cyber-cyan" />
          <Link to="/app" className="font-semibold tracking-tight text-white text-sm">
            AGENT FIREWALL
          </Link>
          <span className="ml-auto text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyber-cyan/10 text-cyber-cyan border border-cyber-cyan/30">
            SOC
          </span>
        </div>

        <nav className="flex-1 overflow-y-auto py-3 px-2.5 space-y-5">
          {navGroups.map((group) => (
            <div key={group.label}>
              <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.end}
                      className={({ isActive }) =>
                        `flex items-center gap-2.5 px-2.5 py-1.5 rounded text-xs font-medium transition-colors ${
                          isActive
                            ? 'bg-obsidian-800 text-cyber-cyan border border-obsidian-700'
                            : 'text-slate-400 hover:text-slate-100 hover:bg-obsidian-850'
                        }`
                      }
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-obsidian-700 text-xs">
          <div className="truncate font-medium text-slate-200">{user?.full_name}</div>
          <div className="truncate text-slate-500 text-[11px]">{user?.email}</div>
          <button
            onClick={handleLogout}
            className="mt-2.5 w-full flex items-center justify-center gap-1.5 py-1.5 px-2 rounded bg-obsidian-800 hover:bg-obsidian-700 text-slate-300 border border-obsidian-700 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-obsidian-700 bg-obsidian-900/80 px-6 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Building2 className="w-4 h-4 text-slate-400" />
            <select
              value={activeOrg?.id || ''}
              onChange={(e) => setActiveOrgById(e.target.value)}
              className="bg-obsidian-800 border border-obsidian-700 rounded px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyber-cyan"
            >
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name} ({org.role})
                </option>
              ))}
            </select>
            <span className="text-[11px] font-mono text-emerald-400 flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              INTERCEPTION ACTIVE
            </span>
          </div>

          <div className="flex items-center gap-4 text-xs text-slate-400">
            <Link to="/docs" className="hover:text-white">
              Docs
            </Link>
            <Link to="/app/evaluation" className="px-2.5 py-1 rounded bg-cyber-cyan/15 text-cyber-cyan border border-cyber-cyan/30 hover:bg-cyber-cyan/25">
              Run Benchmark
            </Link>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
