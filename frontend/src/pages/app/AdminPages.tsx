import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { useAuth } from '../../context/AuthContext';

export const IntegrationsPage: React.FC = () => {
  const [caps, setCaps] = useState<any>({ frameworks: [], llm_providers: [] });
  const [keys, setKeys] = useState<any[]>([]);
  const [keyName, setKeyName] = useState('');
  const [newRawKey, setNewRawKey] = useState('');

  const load = async () => {
    const [c, k] = await Promise.all([api.get('/integrations'), api.get('/integrations/api-keys')]);
    setCaps(c.data);
    setKeys(k.data);
  };

  useEffect(() => { load(); }, []);

  const createKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const { data } = await api.post('/integrations/api-keys', { name: keyName });
    setNewRawKey(data.raw_key);
    setKeyName('');
    load();
  };

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-semibold text-white">API Keys & LLM Integrations</h1>
      <div className="grid md:grid-cols-2 gap-4 text-xs">
        <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-2">
          <div className="font-semibold text-white">Supported Agent Frameworks</div>
          {caps.frameworks?.map((f: any) => (
            <div key={f.id} className="flex justify-between py-1 border-b border-obsidian-800">
              <span>{f.name}</span>
              <span className="font-mono text-emerald-400">{f.status}</span>
            </div>
          ))}
        </div>
        <div className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-2">
          <div className="font-semibold text-white">Configured LLM Providers</div>
          {caps.llm_providers?.map((p: any) => (
            <div key={p.id} className="flex justify-between py-1 border-b border-obsidian-800">
              <span>{p.name} ({p.models.join(', ')})</span>
              <span className={`font-mono ${p.configured ? 'text-emerald-400' : 'text-amber-400'}`}>
                {p.configured ? 'READY' : 'KEY NOT SET'}
              </span>
            </div>
          ))}
        </div>
      </div>

      <form onSubmit={createKey} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3 text-xs max-w-xl">
        <div className="font-semibold text-white">Generate Organization API Key</div>
        <div className="flex gap-2">
          <input required value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="Key label (e.g. LangChain Prod)" className="flex-1 px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
          <button type="submit" className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">Generate</button>
        </div>
        {newRawKey && (
          <div className="p-2.5 rounded bg-emerald-500/15 border border-emerald-500/30 font-mono text-emerald-300">
            Copy now (shown once): {newRawKey}
          </div>
        )}
      </form>

      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800 text-xs">
        {keys.map((k) => (
          <div key={k.id} className="p-3.5 flex items-center justify-between">
            <div>
              <span className="text-white font-medium">{k.name}</span>{' '}
              <span className="font-mono text-slate-400 ml-2">{k.key_prefix}...</span>
            </div>
            <span className={`font-mono ${k.is_active ? 'text-emerald-400' : 'text-rose-400'}`}>
              {k.is_active ? 'ACTIVE' : 'REVOKED'}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

export const TeamPage: React.FC = () => {
  const { activeOrg } = useAuth();
  const [members, setMembers] = useState<any[]>([]);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('SECURITY_ANALYST');
  const [msg, setMsg] = useState('');

  const load = () => {
    if (activeOrg?.id) api.get(`/organizations/${activeOrg.id}/members`).then((r) => setMembers(r.data));
  };
  useEffect(() => { load(); }, [activeOrg?.id]);

  const invite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrg?.id) return;
    const { data } = await api.post(`/organizations/${activeOrg.id}/invite`, { email, role });
    setMsg(`Invitation status: ${data.status} (${data.email})`);
    setEmail('');
    load();
  };

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold text-white">Team Management & RBAC</h1>
      {msg && <div className="p-2.5 rounded bg-cyber-cyan/15 border border-cyber-cyan/30 text-xs text-cyan-300">{msg}</div>}
      <form onSubmit={invite} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 flex flex-wrap gap-3 text-xs">
        <input type="email" required placeholder="teammate@company.com" value={email} onChange={(e) => setEmail(e.target.value)} className="flex-1 min-w-[220px] px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
        <select value={role} onChange={(e) => setRole(e.target.value)} className="px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-slate-200">
          <option value="ORG_ADMIN">ORG_ADMIN</option>
          <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
          <option value="DEVELOPER">DEVELOPER</option>
          <option value="VIEWER">VIEWER</option>
        </select>
        <button type="submit" className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">Invite Member</button>
      </form>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800 text-xs">
        {members.map((m) => (
          <div key={m.id} className="p-3.5 flex items-center justify-between">
            <div>
              <div className="text-white font-medium">{m.full_name}</div>
              <div className="text-slate-400">{m.email}</div>
            </div>
            <span className="font-mono px-2 py-0.5 rounded bg-obsidian-800 border border-obsidian-700 text-cyan-300">{m.role}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<any[]>([]);
  useEffect(() => { api.get('/security/audit-logs').then((r) => setLogs(r.data)); }, []);
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold text-white">Tenant Audit Logs</h1>
      <div className="rounded bg-obsidian-900 border border-obsidian-700 divide-y divide-obsidian-800 text-xs">
        {logs.map((l) => (
          <div key={l.id} className="p-3.5 flex items-center justify-between">
            <div>
              <span className="font-mono text-cyan-300">{l.action}</span>{' '}
              <span className="text-slate-400">({l.resource_type})</span>
            </div>
            <span className="font-mono text-slate-500">{new Date(l.created_at).toLocaleString()}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export const OrgSettingsPage: React.FC = () => {
  const { activeOrg, refreshSession } = useAuth();
  const [name, setName] = useState(activeOrg?.name || '');
  const [newOrgName, setNewOrgName] = useState('');
  const [msg, setMsg] = useState('');

  const updateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrg?.id) return;
    await api.patch(`/organizations/${activeOrg.id}`, { name });
    await refreshSession();
    setMsg('Organization updated.');
  };

  const createOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.post('/organizations', { name: newOrgName });
    setNewOrgName('');
    await refreshSession();
    setMsg('New organization created.');
  };

  return (
    <div className="space-y-6 max-w-xl text-xs">
      <h1 className="text-xl font-semibold text-white">Organization Settings</h1>
      {msg && <div className="p-2.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">{msg}</div>}
      <form onSubmit={updateOrg} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3">
        <div className="font-semibold text-white">Active Organization</div>
        <input value={name} onChange={(e) => setName(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
        <button type="submit" className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">Save Name</button>
      </form>
      <form onSubmit={createOrg} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3">
        <div className="font-semibold text-white">Create Additional Organization Tenant</div>
        <input required placeholder="New Org Name" value={newOrgName} onChange={(e) => setNewOrgName(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
        <button type="submit" className="px-4 py-2 rounded bg-obsidian-800 border border-obsidian-700 text-white">Create Tenant</button>
      </form>
    </div>
  );
};

export const ProfilePage: React.FC = () => {
  const { user, refreshSession } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [msg, setMsg] = useState('');

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.put('/auth/me', { full_name: fullName });
    await refreshSession();
    setMsg('Profile updated.');
  };

  return (
    <div className="space-y-4 max-w-md text-xs">
      <h1 className="text-xl font-semibold text-white">User Profile</h1>
      {msg && <div className="p-2.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">{msg}</div>}
      <form onSubmit={save} className="p-4 rounded bg-obsidian-900 border border-obsidian-700 space-y-3">
        <div className="text-slate-400">Email: <span className="text-white">{user?.email}</span></div>
        <input value={fullName} onChange={(e) => setFullName(e.target.value)} className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white" />
        <button type="submit" className="px-4 py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">Update Profile</button>
      </form>
    </div>
  );
};
