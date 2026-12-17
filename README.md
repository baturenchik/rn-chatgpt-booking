# Rejuvenation Nation ChatGPT bridge — setup draft

Deploy separately from the existing booking service. Do not replace its code.
This draft exposes only an OAuth-protected availability tool via MCP.
There is no hold tool and no customer data collection. Do not submit this draft
as a working booking plugin.

Set PUBLIC_ORIGIN to this bridge's HTTPS origin (not the booking backend),
OAUTH_ISSUER to the managed authorization server's exact registered issuer,
OAUTH_JWKS_URL to its HTTPS signing keys URL, and BOOKING_TOKEN only as a
server-side secret. Never send BOOKING_TOKEN to ChatGPT or commit it.
Register an OAuth resource with audience exactly PUBLIC_ORIGIN/mcp and
scope consultations:read. The provider must issue RS256 JWT access tokens,
and meet OpenAI's discovery, client registration, and PKCE requirements.
Verify the provider exposes the resource server audience OpenAI requests.
The bridge publishes protected-resource metadata at
/.well-known/oauth-protected-resource/mcp.

Before public write capabilities: decide on customer identity and secure
follow-up, add per-user and per-slot abuse limits, expiration and staff
confirmation, test the identity provider and pending holds end to end, and
verify OpenAI review requirements. This draft does not alter live calendars.

Optional anonymous availability: after OAuth is configured and live slot
display has been approved, set ENABLE_ANONYMOUS_AVAILABILITY=true on the
bridge. Only the read-only tool is registered; this does not enable holds.
Use a managed authorization server with hosted email one-time codes and
OpenAI-compatible OAuth registration (for example Auth0 CIMD), then add
a separately scope-checked hold tool. An anonymous MCP session must never
share the write-capable handler.
