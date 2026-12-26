import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../lib/auth';
import { canAccess, ROLE_LABELS } from '../lib/utils';
import { Button } from './ui';

const NAV: { path: string; label: string; icon: string }[] = [
  { path: '/', label: 'Overview', icon: '▦' },
  { path: '/agents', label: 'Agents', icon: '⬡' },
  { path: '/alerts', label: 'Alerts', icon: '▲' },
  { path: '/approvals', label: 'Approvals', icon: '✓' },
  { path: '/policies', label: 'Policies', icon: '§' },
  { path: '/audit', label: 'Audit Log', icon: '☰' },
  { path: '/simulator', label: 'Simulator', icon: '▶' },
  { path: '/settings', label: 'Settings', icon: '⚙' },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  if (!user) return null;

  const visible = NAV.filter((item) => canAccess(user.role, item.path));

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="border-b border-navy-700 bg-navy-900 md:sticky md:top-0 md:flex md:h-screen md:w-64 md:shrink-0 md:flex-col md:border-b-0 md:border-r">
        <div className="flex items-center gap-3 px-5 py-5">
          <span aria-hidden="true" className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500 text-lg font-bold text-navy-950">
            ⛨
          </span>
          <div>
            <p className="text-lg font-bold leading-tight text-slate-50">AEGIS ONE</p>
            <p className="text-xs text-slate-300">AI Agent Security</p>
          </div>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-3 pb-3 md:flex-1 md:flex-col md:overflow-visible">
          {visible.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `flex items-center gap-2 whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium ${
                  isActive
                    ? 'bg-navy-700 text-cyan-200'
                    : 'text-slate-200 hover:bg-navy-800 hover:text-slate-50'
                }`
              }
            >
              <span aria-hidden="true" className="w-4 text-center">{item.icon}</span>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-navy-700 px-5 py-4">
          <p className="truncate text-sm font-medium text-slate-50">{user.full_name}</p>
          <p className="truncate text-xs text-slate-300">{user.email}</p>
          <p className="mt-1 text-xs font-semibold uppercase tracking-wide text-cyan-300">
            {ROLE_LABELS[user.role] ?? user.role}
          </p>
          <Button
            variant="secondary"
            className="mt-3 w-full"
            onClick={async () => {
              await logout();
              navigate('/login');
            }}
          >
            Sign out
          </Button>
        </div>
      </aside>
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
        <Outlet />
      </main>
    </div>
  );
}
