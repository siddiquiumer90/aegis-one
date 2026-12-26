# AEGIS ONE — Frontend

React 18 + TypeScript (strict) + Vite + Tailwind CSS + React Router + TanStack Query + Recharts.
Hand-rolled components (no component library). Dark navy theme, blue/cyan accents.

## Run

```bash
npm install
cp .env.example .env   # optional; defaults to http://localhost:8000
npm run dev            # http://localhost:5173
npm run build          # type-check + production build into dist/
npm test               # Vitest unit tests
```

The backend must be running at `VITE_API_URL` (default `http://localhost:8000`) and allow CORS
from the frontend origin with credentials, since refresh uses an HttpOnly cookie.

## Auth / token storage (MVP trade-off)

- Access token: kept in memory and mirrored to `localStorage` (`aegis_access_token`) so reloads
  keep the session. Sent as `Authorization: Bearer …`.
- Refresh token: never touched by JS — HttpOnly cookie set by the backend, sent via
  `credentials: 'include'` to `POST /api/v1/auth/refresh`. On a 401 the client refreshes once
  and retries the request.
- Known risk: XSS could read the localStorage access token. Before production, move to
  memory-only access token + silent refresh on load.

## Notes

- No mock data anywhere: every view reads the real API and has loading / empty / error states.
- List endpoints are normalised defensively (bare array, `{items}`, or `{results}`).
- Agent/event text is rendered as text only (React escaping; evidence/parameters in `<pre>`),
  never as HTML.
- Severity is shown with icon shape + text label, not colour alone.
- Role-based nav/action hiding mirrors the backend RBAC approximately; the backend remains the
  authority. Direct URL access to a hidden section shows an access-denied page.
- Live alerts: `WS /ws/alerts?token=…` with simple capped-backoff reconnect, shown on Overview
  and Alerts.
