# BLACKTRACE frontend

Vite + React + strict TypeScript frontend for BLACKTRACE.

## Local development

```bash
npm install
npm run dev
```

The dev server listens on port 5173. Set `VITE_API_BASE_URL` to point at the
FastAPI base URL (see `.env.example`). Never commit a `.env` file.

## Scripts

| Script                 | Purpose                        |
| ---------------------- | ------------------------------ |
| `npm run dev`          | Start the Vite dev server      |
| `npm run build`        | Typecheck and build to `dist/` |
| `npm run preview`      | Preview the production build   |
| `npm run typecheck`    | Run `tsc -b --noEmit`          |
| `npm run lint`         | Run ESLint over the project    |
| `npm run format:check` | Verify Prettier formatting     |

## Honesty rules

No simulated or invented security data is rendered as real. Simulated events
must always carry a visible `SIMULATED` label, and the network map only shows
recorded asset relationships.
