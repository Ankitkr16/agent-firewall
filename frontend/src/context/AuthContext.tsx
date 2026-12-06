import React, { createContext, useContext, useEffect, useState } from 'react';
import { api } from '../services/api';
import { Organization, User } from '../types';

interface AuthContextValue {
  user: User | null;
  organizations: Organization[];
  activeOrg: Organization | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: { email: string; password: string; full_name: string; organization_name?: string }) => Promise<void>;
  logout: () => Promise<void>;
  setActiveOrgById: (orgId: string) => void;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(() => localStorage.getItem('afw_active_org_id'));
  const [loading, setLoading] = useState(true);

  const refreshSession = async () => {
    const token = localStorage.getItem('afw_access_token');
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const { data } = await api.get('/auth/me');
      setUser(data.user);
      setOrganizations(data.organizations || []);
      const storedOrg = localStorage.getItem('afw_active_org_id');
      const validOrg = (data.organizations || []).find((o: Organization) => o.id === storedOrg) || data.organizations?.[0];
      if (validOrg) {
        localStorage.setItem('afw_active_org_id', validOrg.id);
        setActiveOrgId(validOrg.id);
      }
    } catch {
      localStorage.removeItem('afw_access_token');
      localStorage.removeItem('afw_refresh_token');
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshSession();
  }, []);

  const login = async (email: string, password: string) => {
    const { data } = await api.post('/auth/login', { email, password });
    localStorage.setItem('afw_access_token', data.access_token);
    localStorage.setItem('afw_refresh_token', data.refresh_token);
    setUser(data.user);
    setOrganizations(data.organizations || []);
    if (data.organizations?.length) {
      localStorage.setItem('afw_active_org_id', data.organizations[0].id);
      setActiveOrgId(data.organizations[0].id);
    }
  };

  const register = async (payload: { email: string; password: string; full_name: string; organization_name?: string }) => {
    const { data } = await api.post('/auth/register', payload);
    localStorage.setItem('afw_access_token', data.access_token);
    localStorage.setItem('afw_refresh_token', data.refresh_token);
    setUser(data.user);
    setOrganizations(data.organizations || []);
    if (data.organizations?.length) {
      localStorage.setItem('afw_active_org_id', data.organizations[0].id);
      setActiveOrgId(data.organizations[0].id);
    }
  };

  const logout = async () => {
    try {
      const refresh = localStorage.getItem('afw_refresh_token');
      await api.post('/auth/logout', refresh ? { refresh_token: refresh } : undefined);
    } catch {
      // ignore
    }
    localStorage.removeItem('afw_access_token');
    localStorage.removeItem('afw_refresh_token');
    localStorage.removeItem('afw_active_org_id');
    setUser(null);
    setOrganizations([]);
    setActiveOrgId(null);
  };

  const setActiveOrgById = (orgId: string) => {
    localStorage.setItem('afw_active_org_id', orgId);
    setActiveOrgId(orgId);
  };

  const activeOrg = organizations.find((o) => o.id === activeOrgId) || organizations[0] || null;

  return (
    <AuthContext.Provider
      value={{ user, organizations, activeOrg, loading, login, register, logout, setActiveOrgById, refreshSession }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
};
