import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { DashboardLayout } from './layouts/DashboardLayout';
import { PublicLayout } from './layouts/PublicLayout';
import {
  ArchitecturePage,
  DocsPage,
  FeaturesPage,
  HowItWorksPage,
  LandingPage,
  PricingPage,
} from './pages/public/PublicPages';
import { LoginPage, RegisterPage } from './pages/public/AuthPages';
import { OverviewPage } from './pages/app/OverviewPage';
import { LiveMonitorPage } from './pages/app/LiveMonitorPage';
import { ActionsPage } from './pages/app/ActionsPage';
import { ApprovalsPage } from './pages/app/ApprovalsPage';
import { AgentsPage, ProjectsPage } from './pages/app/AgentsAndProjectsPage';
import {
  AnomalyMonitoringPage,
  AttackDetectionPage,
  FingerprintsPage,
  PoliciesPage,
  TrustAnalyticsPage,
} from './pages/app/SecurityIntelPages';
import {
  AuthorizationCenterPage,
  DLPMonitoringPage,
  MultiStepTimelinePage,
  ProvenanceExplorerPage,
} from './pages/app/AdvancedSecurityPages';
import { InvestigationPage } from './pages/app/InvestigationPage';
import { EvaluationLabPage } from './pages/app/EvaluationLabPage';
import {
  AuditLogsPage,
  IntegrationsPage,
  OrgSettingsPage,
  ProfilePage,
  TeamPage,
} from './pages/app/AdminPages';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return <div className="min-h-screen bg-obsidian-950 flex items-center justify-center text-xs font-mono text-slate-400">Initializing session...</div>;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<PublicLayout />}>
            <Route path="/" element={<LandingPage />} />
            <Route path="/features" element={<FeaturesPage />} />
            <Route path="/how-it-works" element={<HowItWorksPage />} />
            <Route path="/architecture" element={<ArchitecturePage />} />
            <Route path="/docs" element={<DocsPage />} />
            <Route path="/pricing" element={<PricingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
          </Route>

          <Route
            path="/app"
            element={
              <ProtectedRoute>
                <DashboardLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<OverviewPage />} />
            <Route path="live-monitor" element={<LiveMonitorPage />} />
            <Route path="agents" element={<AgentsPage />} />
            <Route path="projects" element={<ProjectsPage />} />
            <Route path="actions" element={<ActionsPage />} />
            <Route path="authorization" element={<AuthorizationCenterPage />} />
            <Route path="dlp" element={<DLPMonitoringPage />} />
            <Route path="provenance" element={<ProvenanceExplorerPage />} />
            <Route path="multistep" element={<MultiStepTimelinePage />} />
            <Route path="investigation" element={<InvestigationPage />} />
            <Route path="attacks-detected" element={<AttackDetectionPage />} />
            <Route path="approvals" element={<ApprovalsPage />} />
            <Route path="analytics" element={<TrustAnalyticsPage />} />
            <Route path="anomalies" element={<AnomalyMonitoringPage />} />
            <Route path="fingerprints" element={<FingerprintsPage />} />
            <Route path="policies" element={<PoliciesPage />} />
            <Route path="evaluation" element={<EvaluationLabPage />} />
            <Route path="integrations" element={<IntegrationsPage />} />
            <Route path="team" element={<TeamPage />} />
            <Route path="audit-logs" element={<AuditLogsPage />} />
            <Route path="org-settings" element={<OrgSettingsPage />} />
            <Route path="profile" element={<ProfilePage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
