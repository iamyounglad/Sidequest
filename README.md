# SIDEQUEST

**Life's better when you quest.**

SIDEQUEST is a mobile-first quest and rewards platform concept: discover IRL and online challenges, complete them, submit proof, earn reviewed XP, and climb the community leaderboard.

## Current MVP status

The current front-end is a functional browser preview:
- Quest discovery and category filters
- Join quests and keep a personal quest log
- Submit proof links
- Creator preview to publish quests and approve submissions
- XP totals and a local leaderboard
- Responsive mobile-first dark / electric-lime interface

**Important:** the front-end preview stores demo data in the current browser using localStorage. It does not provide real accounts, cross-device sync, secure admin roles, a shared leaderboard, or real cash payouts. The creator preview is not secure and must not be used to approve real rewards.

## Backend foundation (Cloudflare Workers + D1)

The repository now includes an initial Worker API and D1 schema:
- `src/index.js`: health check and public published-quest read endpoint.
- `migrations/0001_initial.sql`: profiles, quests, participants, submissions, and XP ledger.
- `wrangler.jsonc`: Worker and D1 binding configuration.

Account authentication foundation is now implemented: passwords are PBKDF2-SHA-256 hashed, session tokens are stored as SHA-256 hashes and issued in HttpOnly/Secure/SameSite cookies, and login attempts are throttled. Email verification, password reset, role-managed administration, quest writes, and transactional XP awarding are not yet implemented. Do not treat an unverified email address as proof of identity.

### Cloudflare setup

1. In the Cloudflare dashboard, create a **D1 database** named `sidequest-db`.
2. Copy its database ID into `wrangler.jsonc`, replacing `REPLACE_WITH_CLOUDFLARE_D1_DATABASE_ID`.
3. Install Wrangler in a local development environment with Node.js: `npm install -D wrangler`.
4. Authenticate Wrangler: `npx wrangler login`.
5. Apply the schema: `npx wrangler d1 migrations apply sidequest-db --remote`.
6. Set the Worker environment variable `ALLOWED_ORIGINS` to the exact deployed Pages origin (for example, `https://your-site.pages.dev`). Do not use a wildcard for authenticated API traffic.
7. Deploy the Worker: `npx wrangler deploy`.
8. Test `GET /api/health` and `GET /api/quests`.

For local work, copy `.dev.vars.example` to `.dev.vars` and set local values. Never commit secrets or real credentials.

### Current API routes

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Worker and D1 binding health |
| GET | `/api/quests` | Published quests; optional `category` and `limit` query parameters |\n| POST | `/api/auth/register` | Create account; JSON: `displayName`, `email`, `password` (12–128 characters) |\n| POST | `/api/auth/login` | Sign in; JSON: `email`, `password` |\n| POST | `/api/auth/logout` | Revoke current session |\n| GET | `/api/auth/me` | Read current authenticated profile |

Other `/api/*` routes deliberately return `501` until their authorization and validation are implemented. Apply migration `0002_auth.sql` to the existing D1 database before using registration or login. The health endpoint reports `authSchemaReady` once the migration is present.

## Deploy the static preview on Cloudflare Pages

1. In Cloudflare, open **Workers & Pages → Create → Pages → Connect to Git**.
2. Select GitHub repository `iamyounglad/Sidequest`.
3. Production branch: `main`.
4. Build command: leave empty.
5. Build output directory: `/` (repository root).
6. Deploy.

Every push to `main` can trigger a new Pages deployment once the Git connection is configured.

## Local preview

Open `index.html` in a browser. No package installation is required for the static preview.

## Product direction

- Mobile-first, Gen Z-friendly community quest platform.
- Participants earn XP for approved proof submissions.
- Long-term monetization: sponsored quests and brand campaign fees, with cash payouts only after a verified rewards and fraud-prevention system is implemented.
- Visual identity: near-black, electric lime, Space Grotesk + DM Mono.
