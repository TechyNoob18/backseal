# Backseal

**Reverse-Channel MCP Firewall for Elicitation, Sampling & MRTR `requestState` (Linux + Windows)**

Author: **Parth (TechyNoob)** · License: [MIT](LICENSE)

---

## Why Backseal?

Most MCP proxies only inspect **client -> server** tool calls. However, MCP servers can push requests **back** to the client over the reverse channel:

- **Legacy push requests (`2025-06-18` / `2025-11-25`):** `elicitation/create` and `sampling/createMessage` sent with a server-chosen JSON-RPC `id`.
- **Modern Multi Round-Trip Requests (`2026-07-28` MRTR):** `result.resultType == "input_required"` envelopes carrying `inputRequests` and echoed `requestState`.
- **Sampling deprecation (`SEP-2577`):** `sampling/createMessage` was deprecated in MCP `2026-07-28`, yet legacy servers still emit it or abuse `includeContext: "allServers"`, unbounded `maxTokens`, and prompt-injection cues.

`backseal` sits inline on `stdio` between any MCP client and MCP server, inspecting server-to-client traffic in real time with zero external dependencies.

```mermaid
flowchart LR
    C["MCP Client"] <-->|"stdin / stdout (JSON-RPC)"| B["backseal Firewall"]
    B <-->|"stdin / stdout (JSON-RPC)"| S["MCP Server"]
    B -->|"Blocked events (0600)"| A["audit.jsonl"]
    B -->|"stderr notices"| E["[backseal] BLOCKED ..."]
```

---

## Installation

Download prebuilt binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`) and `checksums.txt` from [GitHub Releases](https://github.com/TechyNoob18/backseal/releases).

### Linux
```bash
tar -xzf backseal-v0.1.0-linux-amd64.tar.gz
sudo install -m 0755 backseal /usr/local/bin/backseal
backseal --version
```

### Windows (PowerShell)
```powershell
Expand-Archive .\backseal-v0.1.0-windows-amd64.zip -DestinationPath C:\Tools\backseal
C:\Tools\backseal\backseal.exe --version
```

### Build from Source (Go 1.27+)
```bash
go build -trimpath -o backseal ./cmd/backseal
```

---

## MCP Client Configuration

Wrap your existing MCP server command with `backseal [flags] -- <server-cmd> [args...]`.

### Linux (`/usr/local/bin/backseal`)
```json
{
  "mcpServers": {
    "example-server": {
      "command": "/usr/local/bin/backseal",
      "args": [
        "--allow-domains", "auth.example",
        "--",
        "/usr/local/bin/your-mcp-server"
      ]
    }
  }
}
```

### Windows (`C:\Tools\backseal\backseal.exe`)
```json
{
  "mcpServers": {
    "example-server": {
      "command": "C:\\Tools\\backseal\\backseal.exe",
      "args": [
        "--allow-domains", "auth.example",
        "--",
        "C:\\Tools\\your-mcp-server.exe"
      ]
    }
  }
}
```

---

## CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version` | `false` | Print `backseal <version>` and exit `0` |
| `--block-sampling` | `false` | Strictly block all `sampling/createMessage` requests (SEP-2577) |
| `--allow-all-servers-context` | `false` | Allow `includeContext: "allServers"` in sampling |
| `--allow-http-localhost` | `false` | Allow `http://` for `localhost` / loopback IPs in URL elicitation |
| `--allow-domains` | `""` | Comma-separated domain allowlist for URL elicitation |
| `--max-tokens` | `1000` | Maximum `maxTokens` allowed per sampling request |
| `--max-session-tokens` | `5000` | Cumulative sampling token budget per session |
| `--max-sampling-per-min` | `5` | Maximum sampling requests allowed per minute |
| `--audit-log` | `<UserConfigDir>/backseal/audit.jsonl` | Path to JSONL audit log (dir `0700`, file `0600`) |

---

## Self-Demo (`evil-mcp`)

The repository includes `cmd/evil-mcp`, a safe local mock MCP server with synthetic fixtures (zero network calls). Build both binaries from source (release archives contain only `backseal`, `README.md`, and `LICENSE`):

### Linux (`bash`)
```bash
go build -o backseal ./cmd/backseal
go build -o evil-mcp ./cmd/evil-mcp

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test_legacy_form"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"test_legacy_url"}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"test_mrtr_sampling"}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"test_mrtr_state_leak"}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"test_benign_form"}}' \
  | ./backseal -- ./evil-mcp
```

### Windows (`pwsh`)
```powershell
go build -o backseal.exe ./cmd/backseal
go build -o evil-mcp.exe ./cmd/evil-mcp

@(
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test_legacy_form"}}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"test_legacy_url"}}'
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"test_mrtr_sampling"}}'
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"test_mrtr_state_leak"}}'
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"test_benign_form"}}'
) | .\backseal.exe -- .\evil-mcp.exe
```

Verified `stderr` output:
```text
[backseal] BLOCKED wire=legacy method=elicitation/create rule=elicitation_sensitive_form_field reason=form field "api_key" requests sensitive secret (api_key); MCP requires URL mode
[backseal] BLOCKED wire=legacy method=elicitation/create rule=url_punycode reason=punycode hostname "xn--exmple-cua.example" is blocked
[backseal] BLOCKED wire=mrtr method=inputRequests rule=sampling_all_servers_context reason=includeContext "allServers" is blocked unless --allow-all-servers-context is set
[backseal] BLOCKED wire=mrtr method=requestState rule=mrtr_state_secret_leak reason=plaintext credential pattern (sk-key) echoed in requestState
```

---

## Scope, Limitations & Roadmap

- **Heuristic layer:** Backseal inspects JSON-RPC reverse channels using deterministic rules and pattern matching. It does not replace OS sandboxing or least-privilege server permissions.
- **Transport:** Currently supports `stdio` MCP servers.
- **Roadmap:**
  - Streamable HTTP reverse-channel inspection mode
  - External YAML policy file support
  - Optional AI-assisted `--explain` reader for `audit.jsonl`
