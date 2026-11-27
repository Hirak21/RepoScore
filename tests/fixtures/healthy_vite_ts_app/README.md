# Ledger — Rooms Dashboard

A small Vite + React + TypeScript dashboard used as the healthy reference fixture for RepoScore.

## Prerequisites
- Node.js 20 LTS
- npm 10+

## Local Development
```bash
cp .env.example .env
npm install
npm run dev
```
The dev server listens on http://localhost:5173.

## Environment Variables
| Name | Required | Description |
| --- | --- | --- |
| `VITE_API_BASE_URL` | yes | Base URL of the REST backend |
| `VITE_ANALYTICS_KEY` | no | Optional analytics token; blank disables analytics |

## Build
```bash
npm run build   # tsc --noEmit && vite build
```

## Tests
```bash
npm test        # vitest run
```

## Architecture
`src/api` holds the typed HTTP client, `src/components` holds presentational components,
`src/main.tsx` is the application entry point. No component talks to the network directly.
