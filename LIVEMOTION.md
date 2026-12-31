# Livemotion's fork

Branch `livemotion` (default). Upstream's `build.yaml` is disabled; our image is built by
`.github/workflows/livemotion-images.yaml` (`ghcr.io/livemotionch/rustdesk-server`,
`docker/Dockerfile.livemotion`). Deployment: lm-infra `docs/rustdesk.md`,
`deploy/coolify-compose.yml`.

## What we changed

1. **Production Hub login** (`src/hub_auth.rs`). hbbs refuses a connection
   (`PunchHoleRequest`, `RequestRelay`) without a valid token in the request's `token`
   field, which the stock client fills with its account's access token:
   - a **session token** this server issued after a Hub sign-in (HS256 with a key generated
     in the data directory, `session.key`; `SESSION_DAYS`, default 14), or
   - a **Hub agent token** (`lmhub auth token --audience rustdesk`, RS256, checked against
     the Hub's JWKS: `iss`, `aud` = `HUB_CLIENT_ID`, `token_use: "agent"`).

   Both need a Hub role in `HUB_ROLES` (default `admin,employee`). Each connection is
   logged (`hub_auth: connect to <id> from <addr> by <email> …`). Machines that only
   register (the controlled side) need no login. `HUB_LOGIN=N` turns it all off.

   The HTTP API (`API_PORT`, 21114) has what the stock client calls for an OIDC login:
   `/api/login-options` (one option, "Livemotion"), `/api/oidc/auth`,
   `/api/oidc/auth-query`, `/api/currentUser`, plus `/api/oidc/callback` for the Hub
   (authorization code with PKCE, `HUB_CLIENT_SECRET`). Address books, groups, audit and
   the rest of Pro's API answer 404. Set the client's API server to `PUBLIC_URL`.

2. **Server side of the rendezvous key exchange** (`handle_listener_inner`). Upstream's
   OSS hbbs never sends `KeyExchange`, so a client with a token waits `READ_TIMEOUT` and
   then sends the token in the clear. hbbs now offers a key (version 0, signed with the
   server key) on every TCP connection; clients that don't want it skip it.

Not changed: hbbr pairs relay connections by UUID after `-k` (server key) only; the
UUID comes from hbbs, which only forwards it for a logged-in request.
