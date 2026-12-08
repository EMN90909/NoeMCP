# NoeMCP

NoeMCP is the relay and endpoint service for Noqeri MCP servers. The Noqeri SDK owns the local compiler tools; this service provides authenticated, bounded transport between an MCP client and that SDK.

## Modes

- `noqeri mcp start` runs an MCP server on the user's device.
- `noqeri mcp --preview domain noqeri` creates a temporary public endpoint at `https://noemcp-tunnel.onrender.com/<random-id>/mcp` and forwards requests to the local SDK.
- `noqeri mcp --build release domain example.com` publishes a Noqeri-built MCP server through a verified custom domain.

The `<random-id>` is a cryptographically generated 32-character identifier. It is not an authentication credential: every tunnel must still use a bearer token when MCP authentication is enabled.

## Security defaults

`noqeri mcp --login` creates a five-minute challenge session, opens the hosted `/auth/<session-id>` page, and polls until the browser completes Email, GitHub, or Google sign-in. The server verifies the provider session and returns a one-time `nq_live_...` credential to `~/.noqeri/credentials.nqon`; the raw verifier never leaves the terminal process or gets stored.

The relay enforces tunnel ownership, expiration, idle expiry, request-size limits, rate limits, concurrent-request limits, method allowlists, and bounded SDK queues.

`NOEMCP_ALLOW_INSECURE_LOGIN=true` exists only for local development and tests. It must not be enabled on a public deployment.

Render terminates HTTPS for the configured custom domain; the service therefore listens on HTTP inside the Render container by default. The built-in certificate manager is intended for standalone deployments and local testing.

## Limits

The default limits are 2 hours per tunnel, 10 minutes idle time, 60 MCP requests per minute, 4 concurrent requests, and 256 KiB per request. These are safety boundaries, not a substitute for durable storage, account authentication, or a distributed queue. A horizontally scaled deployment must add a shared tunnel registry and queue before routing traffic to multiple instances.
