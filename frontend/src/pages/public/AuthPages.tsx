import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { api } from '../../services/api';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [showReset, setShowReset] = useState(false);
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetMsg, setResetMsg] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(email, password);
      navigate('/app');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Login failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleForgot = async () => {
    setResetMsg('');
    try {
      const { data } = await api.post('/auth/forgot-password', { email });
      if (data.reset_token) setResetToken(data.reset_token);
      setResetMsg(data.message);
    } catch (err: any) {
      setResetMsg(err.response?.data?.detail || 'Failed to issue reset token');
    }
  };

  const handleReset = async () => {
    setResetMsg('');
    try {
      const { data } = await api.post('/auth/reset-password', { reset_token: resetToken, new_password: newPassword });
      setResetMsg(data.message);
      setShowReset(false);
    } catch (err: any) {
      setResetMsg(err.response?.data?.detail || 'Reset failed');
    }
  };

  return (
    <div className="max-w-md mx-auto px-6 py-16">
      <div className="p-6 rounded-lg bg-obsidian-900 border border-obsidian-700 space-y-5">
        <div className="flex items-center gap-2 text-white font-semibold">
          <Shield className="w-5 h-5 text-cyber-cyan" />
          <span>Sign in to Agent Firewall</span>
        </div>

        {error && <div className="p-2.5 rounded bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{error}</div>}
        {resetMsg && <div className="p-2.5 rounded bg-cyber-cyan/15 border border-cyber-cyan/30 text-xs text-cyan-300">{resetMsg}</div>}

        {!showReset ? (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Work Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white focus:border-cyber-cyan focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white focus:border-cyber-cyan focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold text-sm hover:bg-cyan-400 disabled:opacity-50"
            >
              {submitting ? 'Authenticating...' : 'Sign in'}
            </button>
            <div className="flex items-center justify-between text-xs text-slate-400">
              <button type="button" onClick={() => setShowReset(true)} className="hover:text-cyber-cyan">
                Forgot password?
              </button>
              <Link to="/register" className="hover:text-cyber-cyan">Create account</Link>
            </div>
          </form>
        ) : (
          <div className="space-y-3 text-xs">
            <input
              type="email"
              placeholder="Account email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white"
            />
            <button type="button" onClick={handleForgot} className="w-full py-1.5 rounded bg-obsidian-800 border border-obsidian-700 text-white">
              Request Reset Token
            </button>
            <input
              type="text"
              placeholder="Reset token"
              value={resetToken}
              onChange={(e) => setResetToken(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white"
            />
            <input
              type="password"
              placeholder="New password (8+ chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-white"
            />
            <button type="button" onClick={handleReset} className="w-full py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold">
              Confirm Password Reset
            </button>
            <button type="button" onClick={() => setShowReset(false)} className="text-slate-400 hover:text-white">
              Back to login
            </button>
          </div>
        )}
      </div>
    </div>
  );
};

export const RegisterPage: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [orgName, setOrgName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await register({ full_name: fullName, email, password, organization_name: orgName || `${fullName}'s Org` });
      navigate('/app');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Registration failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-md mx-auto px-6 py-14">
      <div className="p-6 rounded-lg bg-obsidian-900 border border-obsidian-700 space-y-5">
        <div className="flex items-center gap-2 text-white font-semibold">
          <Shield className="w-5 h-5 text-cyber-cyan" />
          <span>Create Organization & Account</span>
        </div>
        {error && <div className="p-2.5 rounded bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{error}</div>}
        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Full Name</label>
            <input
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Organization Name</label>
            <input
              required
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Acme AI Security"
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Work Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Password (min 8 characters)</label>
            <input
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3 py-2 rounded bg-obsidian-950 border border-obsidian-700 text-sm text-white"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2 rounded bg-cyber-cyan text-obsidian-950 font-semibold text-sm hover:bg-cyan-400 disabled:opacity-50"
          >
            {submitting ? 'Creating workspace...' : 'Register & Launch Console'}
          </button>
          <div className="text-xs text-slate-400 text-center">
            Already registered? <Link to="/login" className="text-cyber-cyan">Sign in</Link>
          </div>
        </form>
      </div>
    </div>
  );
};
