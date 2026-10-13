# radar-api

## Local Setup

```bash
bun install
export DATABASE_URL='postgres://USER:PASSWORD@HOST:5432/DATABASE?sslmode=require'
bun run dev
```

The API requires `DATABASE_URL` and applies the PostgreSQL schema on startup. Set the same variable in the Render service environment; for Neon, copy the pooled connection string from the Neon dashboard.

To run the development seed against the configured database:

```bash
bun run src/seed.ts
```

The seed truncates application tables and is intended only for a disposable development database. Existing data in `data/radar.db` is not imported automatically; export/import it separately before switching a live deployment.
