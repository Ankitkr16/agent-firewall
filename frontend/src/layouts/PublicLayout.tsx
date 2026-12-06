import React from 'react';
import { Link, Outlet } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const PublicLayout: React.FC = () => {
  const { user } = useAuth();

  return (
    <div className="min-h-screen flex flex-col bg-obsidian-950 text-slate-200">
      <header className="h-16 border-b border-obsidian-800 bg-obsidian-900/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto h-full px-6 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5 font-semibold text-white tracking-tight">
            <Shield className="w-5 h-5 text-cyber-cyan" />
            <span>AGENT FIREWALL</span>
          </Link>

          <nav className="hidden md:flex items-center gap-6 text-sm text-slate-400">
            <Link to="/features" className="hover:text-white">Features</Link>
            <Link to="/how-it-works" className="hover:text-white">How It Works</Link>
            <Link to="/architecture" className="hover:text-white">Architecture</Link>
            <Link to="/docs" className="hover:text-white">Docs</Link>
            <Link to="/pricing" className="hover:text-white">Pricing</Link>
          </nav>

          <div className="flex items-center gap-3 text-sm">
            {user ? (
              <Link
                to="/app"
                className="px-3.5 py-1.5 rounded bg-cyber-cyan text-obsidian-950 font-semibold hover:bg-cyan-400"
              >
                Open Console
              </Link>
            ) : (
              <>
                <Link to="/login" className="px-3 py-1.5 text-slate-300 hover:text-white">
                  Sign in
                </Link>
                <Link
                  to="/register"
                  className="px-3.5 py-1.5 rounded bg-cyber-cyan text-obsidian-950 font-semibold hover:bg-cyan-400"
                >
                  Start Free
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        <Outlet />
      </main>

      <footer className="border-t border-obsidian-800 py-8 px-6 text-xs text-slate-500">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4">
          <div>Agent Firewall — Action-Aware Security Middleware for Autonomous AI Agents</div>
          <div className="font-mono">Intercept • Verify • Score • Decide • Audit</div>
        </div>
      </footer>
    </div>
  );
};
