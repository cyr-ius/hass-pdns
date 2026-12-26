# Agent guide

## Tests

```bash
uv sync --group dev
uv run pytest
```

- The tests use `pytest-homeassistant`. Its release must match the `homeassistant` one: upgrade both together.
- DNS code is tested against `tests/dns_server.py`, a server on the loopback. No test reaches a real network service.

## Security invariants

Each one is covered by a test in `tests/test_pdns.py`:

- A DNS update success that the server did not sign (TSIG) is never trusted.
- The answer of the public IP service is untrusted: its size is bounded, and only a global address of the expected family is published.
- The TSIG secret never appears in an error message.
