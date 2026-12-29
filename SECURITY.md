# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities through **GitHub Private Vulnerability Reporting** on the `TechyNoob18/backseal` repository (under the **Security** tab -> **Advisories** -> **Report a vulnerability**).

Do not open public issues for undisclosed vulnerabilities.

## Scope & Security Model

`backseal` is a heuristic local defense-in-depth layer for MCP stdio reverse channels (`elicitation/create`, `sampling/createMessage`, and MRTR `requestState` / `inputRequests`). It is **not** a kernel sandbox, container, or replacement for OS-level isolation, least-privilege MCP server permissions, or client-side URL/OAuth verification.
