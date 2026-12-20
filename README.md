# mcp-unitflow

Standard MCP (Model Context Protocol) host adapter for **UnitFlow M-Proto** (`unitflow-core@0.1.0-rc2`).
Exposes 25 `unitflow_*` tools, MCP prompts, and workflow resources over **stdio JSON-RPC 2.0** or **Streamable HTTP (`POST /mcp`)**, with OS-confined private sandboxes (`bwrap-emptyroot-netns` on Linux), monotonic lease fencing, blind-first independent auditing, certified export, and an optional HTTP/HTTPS Companion Web UI.

## Protocol Support

- **MCP Specification Versions**: `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`
- **Legacy Downgrade Flags**:
  - `UNITFLOW_MPROTO_MCP_PROTOCOL_DEFAULT` — fallback protocol version when a client omits or sends an unrecognized `protocolVersion`
  - `UNITFLOW_MPROTO_LEGACY_TEXT_ONLY=1` — omits `structuredContent` on `tools/call` responses while keeping JSON in `content[0].text` for strict `2024-11-05` clients

## Quick Start

Requires **Node.js `>=22.19.0`** (Node `>=24.9.0` recommended for full suite testing).

### 1. Pure Stdio MCP (default — zero network ports opened)

```bash
node ./bin/mcp-unitflow-server.mjs
```

### 2. Hybrid Stdio MCP + Optional Companion Web UI (`127.0.0.1` loopback)

```bash
UNITFLOW_MPROTO_MODE=both \
UNITFLOW_MPROTO_WEB_UI=1 \
UNITFLOW_MPROTO_CONTROL_PORT=8787 \
UNITFLOW_MPROTO_UI_SECRET="replace-with-strong-secret-key" \
UNITFLOW_MPROTO_UI_THEME=default \
node ./bin/mcp-unitflow-server.mjs
```

Security invariants enforced by the Web UI backend:
- **Fail-closed auth**: refuses to start Web UI without `UNITFLOW_MPROTO_UI_SECRET` (or explicit token authority secret).
- **Cookie cache**: secret-key login issues an `HttpOnly; SameSite=Strict` (`; Secure` over TLS) `uf_ck` session cookie.
- **Strict loopback-only Settings**: `GET/PATCH /v1/settings`, `PATCH /v1/config`, and workflow mutations are strictly restricted to direct `127.0.0.1` / `::1` loopback connections (remote clients and reverse-proxied requests are read-only viewers, returning `403 SETTINGS_LOOPBACK_ONLY`).
- **Bearer-only MCP endpoint**: `POST /mcp` strictly requires `Authorization: Bearer <token>` and never accepts browser cookies.
- **Multi-worker resilience**: when multiple local client workers launch `mode=both` concurrently on the same `UNITFLOW_MPROTO_CONTROL_PORT`, secondary workers automatically fall back to an ephemeral loopback port (`0`) on `EADDRINUSE` so stdio MCP never crashes.

## Verification

```bash
npm test
```

## Platform Status

- **Linux x64**: Full live verification including `bwrap-emptyroot-netns` OS sandbox confinement, stdio MCP, Streamable HTTP + TLS, and Companion Web UI.
- **macOS / Windows**: Cross-platform fallback paths and unit tests included; physical macOS/Windows runtime verification is currently experimental.

## License

`GPL-3.0-only` — see [LICENSE](./LICENSE).
