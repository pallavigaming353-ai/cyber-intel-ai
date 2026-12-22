# P1a — React + TypeScript + Vite Frontend Migration

> **Branch:** `feature/p1-frontend-postgres`
> **Status:** Implemented, typechecked, built, and served by FastAPI (`frontend/dist`) with `backend/app/static/` preserved as a controlled fallback.

## Architecture

```text
frontend/
├── index.html                  # Vite HTML entrypoint
├── vite.config.ts              # /api -> 127.0.0.1:8000 proxy (preserves same-origin cookies)
├── tailwind.config.js          # Dark-navy intelligence theme tokens
├── postcss.config.js           # Tailwind + Autoprefixer pipeline
├── package.json                # React 18.3, Vite 5.4, Tailwind 3.4, PostCSS 8.4, TS 5.6
├── package-lock.json           # Reproducible lockfile (npm ci)
├── tsconfig.json               # Strict TypeScript (ES2020)
└── src/
    ├── main.tsx                # React 18 StrictMode entrypoint
    ├── index.css               # Tailwind layers & shared UI utility classes
    ├── App.tsx                 # Session, rotation-gate, and RBAC-aware page routing
    ├── api/
    │   ├── client.ts           # Centralized fetch client (credentials: same-origin, X-CSRF-Token)
    │   ├── auth.ts             # /health, /auth/{csrf,login,register,me,rotate-password,logout}
    │   ├── investigations.ts   # /investigations list/get/create/update/share
    │   └── admin.ts            # /admin/{overview,officers,audit-logs,audit-logs/verify}
    ├── auth/AuthContext.tsx    # Cookie-backed session state (no localStorage/sessionStorage)
    ├── components/             # AlertBanner, Badge, Modal, Loading/Empty/Error States
    ├── layouts/AppLayout.tsx   # Responsive sidebar + mobile drawer + Officer ID badge
    ├── hooks/useAsync.ts       # Reusable async state hook with unmount safety
    ├── pages/
    │   ├── AuthPage.tsx
    │   ├── RotatePasswordPage.tsx
    │   ├── DashboardPage.tsx
    │   ├── CasesPage.tsx
    │   ├── AdminOverviewPage.tsx
    │   ├── AdminOfficersPage.tsx
    │   └── AdminAuditPage.tsx
    └── types/api.ts            # Strict TS contracts matching FastAPI schemas
```

## Security Properties

- **Zero token storage in browser JS:** `localStorage` and `sessionStorage` are never used for tokens.
- **HttpOnly cookie + CSRF:** Every request uses `credentials: "same-origin"`; unsafe methods (`POST`/`PUT`/`PATCH`/`DELETE`) automatically attach `X-CSRF-Token` from the `cia_csrf` cookie.
- **XSS-safe rendering:** React JSX auto-escapes all API output; zero `dangerouslySetInnerHTML`, `innerHTML`, or inline `onclick=` attributes exist in `frontend/src/`.
- **Strict CSP compatibility:** Built bundle loads cleanly under `script-src 'self'`.
- **No fake data:** Every KPI, table row, and status indicator comes strictly from live API responses.

## Fallback Retention Policy

`backend/app/static/{index.html,app.js}` is intentionally **retained** as a controlled fallback until final staging review signs off on retiring it. FastAPI prefers `frontend/dist/index.html` and `/assets/` whenever `frontend/dist` exists.

## ES2020 Compatibility Fix

During initial `tsc --noEmit`, `String.prototype.replaceAll` failed under `target: "ES2020"` in `AppLayout.tsx` and `DashboardPage.tsx`. Both were updated to `.replace(/_/g, " ")`.

## Build Results

- `npm run typecheck` (`tsc --noEmit`): **PASS**
- `npm run build` (`vite build`): **PASS** (`49 modules`, `dist/index.html 0.48 kB`, `CSS 21.08 kB / 4.25 kB gzip`, `JS 193.41 kB / 56.81 kB gzip`, `1.32s`)
