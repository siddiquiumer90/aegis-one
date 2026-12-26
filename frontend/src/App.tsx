import type { ReactNode } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import Layout from './components/Layout';
import { Button, Card, LoadingState, PageHeader } from './components/ui';
import { useAuth } from './lib/auth';
import { canAccess } from './lib/utils';
import { ForgotPasswordPage, LoginPage, RegisterPage } from './pages/AuthPages';
import OverviewPage from './pages/OverviewPage';
import AgentsPage from './pages/AgentsPage';
import AgentDetailPage from './pages/AgentDetailPage';
import AlertsPage from './pages/AlertsPage';
import ApprovalsPage from './pages/ApprovalsPage';
import AuditPage from './pages/AuditPage';
import PoliciesPage from './pages/PoliciesPage';
import SimulatorPage from './pages/SimulatorPage';
import SettingsPage from './pages/SettingsPage';
import { Link } from 'react-router-dom';

function Protected({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <main className="flex min-h-screen items-center justify-center">
        <LoadingState label="Checking your session…" />
      </main>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <>{children}</>;
}

/** Role gate: direct URL access to a hidden section gets an honest denial, not a blank page. */
function RoleGate({ path, children }: { path: string; children: ReactNode }) {
  const { user } = useAuth();
  if (!user) return null;
  if (!canAccess(user.role, path)) {
    return (
      <>
        <PageHeader title="Access denied" />
        <Card>
          <p className="text-sm text-slate-200">
            Your role does not have access to this section. Ask an Admin if you need it.
          </p>
          <Link to="/">
            <Button className="mt-4">Back to overview</Button>
          </Link>
        </Card>
      </>
    );
  }
  return <>{children}</>;
}

function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" />
      <Card>
        <p className="text-sm text-slate-200">That page does not exist.</p>
        <Link to="/">
          <Button className="mt-4">Back to overview</Button>
        </Link>
      </Card>
    </>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route
        element={
          <Protected>
            <Layout />
          </Protected>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="/agents" element={<RoleGate path="/agents"><AgentsPage /></RoleGate>} />
        <Route path="/agents/:id" element={<RoleGate path="/agents"><AgentDetailPage /></RoleGate>} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/approvals" element={<ApprovalsPage />} />
        <Route path="/policies" element={<RoleGate path="/policies"><PoliciesPage /></RoleGate>} />
        <Route path="/audit" element={<RoleGate path="/audit"><AuditPage /></RoleGate>} />
        <Route path="/simulator" element={<RoleGate path="/simulator"><SimulatorPage /></RoleGate>} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
