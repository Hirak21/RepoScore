# Ledger API

Reference FastAPI service used as the healthy Python fixture for RepoScore.

## Prerequisites
- Python 3.11+

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
```

## Run
```bash
uvicorn app.main:app --reload
```

## Environment Variables
| Name | Required | Description |
| --- | --- | --- |
| `LEDGER_DATABASE_URL` | yes | SQLAlchemy database URL |
| `LEDGER_API_TOKEN` | yes | Bearer token for admin routes |
| `LEDGER_LOG_LEVEL` | no | Logging level, defaults to INFO |

## Tests
```bash
pytest -q
```

## Architecture
`app/main.py` wires routers; `app/routers` holds route modules; `app/deps.py` centralises
authentication dependency injection so every mutating route declares `Depends(require_token)`.
