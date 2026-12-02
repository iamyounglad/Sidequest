# SIDEQUEST

**Life's better when you quest.**

SIDEQUEST is a mobile-first quest and rewards platform. Discover IRL and online challenges, join quests, submit proof, earn XP after staff review, and climb the community leaderboard.

## Live product

- Cloudflare Worker: `sidequest.adewoluoluwa52.workers.dev`
- GitHub: `iamyounglad/Sidequest`
- Hosting and API: Cloudflare Workers
- Database: Cloudflare D1 (`sidequest-db`)

## Current MVP features

- Mobile-first quest discovery and category filters
- Account registration, sign-in, sign-out and session lookup
- Password hashing with PBKDF2-SHA-256
- Hashed session tokens in HttpOnly, Secure, SameSite cookies
- Authentication attempt throttling
- Join quests and view a server-backed personal quest log
- Submit HTTPS proof links or written proof
- Staff-only pending submission queue
- Staff approval or rejection of submissions
- XP ledger awards once per approved submission
- Shared leaderboard based on approved XP
- Staff-only quest publishing
- D1-backed persistence across devices

## API routes

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Worker, D1 and auth-schema health |
| GET | `/api/quests` | Published quest board |
| POST | `/api/auth/register` | Create a member account |
| POST | `/api/auth/login` | Sign in |
| POST | `/api/auth/logout` | Revoke current session |
| GET | `/api/auth/me` | Current account |
| POST | `/api/quests/:id/join` | Join a published quest |
| GET | `/api/me/quests` | Current member's quest log |
| POST | `/api/quests/:id/submissions` | Submit proof |
| GET | `/api/admin/submissions` | Staff pending review queue |
| POST | `/api/admin/submissions/:id/review` | Approve or reject proof |
| POST | `/api/quests` | Staff publish a quest |
| GET | `/api/leaderboard` | Shared XP leaderboard |

## Database setup

The Worker is configured in `wrangler.jsonc` to use the D1 database `sidequest-db`. Apply the migrations to the production database before relying on registration and quest workflows:

```bash
npx wrangler d1 migrations apply sidequest-db --remote
```

Migrations:
- `0001_initial.sql` — profiles, quests, participants, submissions and XP ledger
- `0002_auth.sql` — email/password fields, sessions and authentication rate limits

The health route reports `authSchemaReady: true` when the authentication migration is available.

## Staff access

Normal registrations receive the `member` role. Only accounts with the `admin` or `moderator` role can publish quests or review submissions. After the owner has registered, an existing administrator must promote the owner's account in D1. Do not expose a public admin-registration route.

Example D1 SQL (replace the email with the exact owner account email):

```sql
UPDATE profiles
SET role = 'admin'
WHERE email = 'owner@example.com';
```

## Important limitations

- Email verification and password reset are not implemented yet.
- Cash payouts are not implemented. XP is an in-app score only.
- Quest proof links are reviewed by authorised staff; do not submit private or sensitive material.
- Keep Cloudflare secrets and account credentials out of GitHub.
- Configure `ALLOWED_ORIGINS` only if the frontend is served from a separate origin. Same-origin Worker hosting is supported.

## Local development

Install Wrangler, authenticate, and deploy:

```bash
npm install -D wrangler
npx wrangler login
npx wrangler deploy
```

Never commit real credentials, tokens, or local `.dev.vars` files.
