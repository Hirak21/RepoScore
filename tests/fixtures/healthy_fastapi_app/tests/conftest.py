"""Test-time configuration for the Ledger API fixture."""

import os

# The app fails closed (503) when no token is configured, so tests supply one.
os.environ.setdefault("LEDGER_API_TOKEN", "test-token")
