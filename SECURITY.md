# Security Policy

HuntMCP is security tooling that drives real tools through an AI agent, so
we take reports about its own safety controls (scope gates, sandboxing,
rate limits, secret handling) seriously.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:
the **Report a vulnerability** button on the repository's
[Security tab](https://github.com/ankitsingh015/HuntMCP/security/advisories/new). Do not open a public issue
or pull request for a suspected vulnerability.

Useful details: the affected file and line, the commit you checked, how an
attacker would reach it, and whether you ran it or only read the code.

## What to expect

This is a solo-maintained project, so these are targets, not guarantees:

- Acknowledgement within 7 days.
- An assessment (valid, not applicable, or needs more information) within
  30 days.
- Fixes for valid, reachable issues are released before details are
  published. We are happy to coordinate a disclosure date with you; 90 days
  from the report is a reasonable upper bound.
- Credit in the published advisory, or in the fix, if you ask for it.

## Scope

In scope: the code on the `main` branch, including the MCP servers in
`mcp-servers/`, the scope-gate hook in `scripts/hooks/`, the sandbox
runner, and the Go backend in `backend/`.

Out of scope:

- MCP servers that are disabled by default in `.claude/settings.json`
  (`disabledMcpjsonServers`) while they remain disabled, for example the
  cloud post-exploitation servers, `local-privesc-mcp` and `ad-recon-mcp`.
  Findings in them are still welcome and will be fixed before the server is
  enabled, but they are not treated as vulnerabilities in a supported
  setup.
- Deliberately vulnerable test fixtures under `tests/`.
- Findings that require the user to have already disabled or modified a
  security control themselves.

## Threat model in one paragraph

The agent that calls these tools can be steered by untrusted content from
a test target (prompt injection). Tool parameters that come from the agent
are therefore treated as untrusted: they must not be able to reach files
outside the engagement workspace, widen host permissions, or send traffic to
hosts outside the engagement scope. A bug that lets agent-supplied input do
any of those is in scope.
