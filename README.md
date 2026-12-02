# SIDEQUEST

**Life's better when you quest.**

SIDEQUEST is a mobile-first quest and rewards platform concept: discover IRL and online challenges, complete them, submit proof, earn reviewed XP, and climb the community leaderboard.

## Current MVP status

This first GitHub build is a functional front-end preview:
- Quest discovery and category filters
- Join quests and keep a personal quest log
- Submit proof links
- Creator preview to publish quests and approve submissions
- XP totals and a local leaderboard
- Responsive mobile-first dark / electric-lime interface

**Important:** this version stores demo data in the current browser using localStorage. It does not yet provide real accounts, cross-device sync, secure admin roles, a shared leaderboard, or real cash payouts. The creator preview is intentionally not secure and must not be used to approve real rewards. The next engineering phase is Cloudflare Workers + D1 authentication, database-backed quests/submissions, role-protected moderation, and an auditable XP ledger.

## Deploy on Cloudflare Pages

This is a static site; no build command is needed.

1. In Cloudflare, open **Workers & Pages → Create → Pages → Connect to Git**.
2. Select GitHub repository `iamyounglad/Sidequest`.
3. Production branch: `main`.
4. Build command: leave empty.
5. Build output directory: `/` (repository root).
6. Deploy.

Every push to `main` will trigger a new Pages deployment once the Git connection is configured.

## Local preview

Open index.html in a browser. No package installation is required.

## Product direction

- Mobile-first, Gen Z-friendly community quest platform.
- Participants earn XP for approved proof submissions.
- Long-term monetization: sponsored quests and brand campaign fees, with cash payouts only after a verified rewards and fraud-prevention system is implemented.
- Visual identity: near-black, electric lime, Space Grotesk + DM Mono.
