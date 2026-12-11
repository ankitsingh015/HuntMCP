<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:6366f1,100:8b5cf6&height=160&section=header&text=HuntMCP&fontSize=60&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=Multi-agent%20bug%20bounty%20hunting%20on%20Claude%20Code%20%2B%20MCP&descAlignY=60&descSize=16" width="100%" alt="HuntMCP banner"/>

[![CI](https://github.com/ankitsingh015/HuntMCP/actions/workflows/ci.yml/badge.svg)](https://github.com/ankitsingh015/HuntMCP/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Harness](https://img.shields.io/badge/harness-Claude%20Code-purple)
![MCP servers](https://img.shields.io/badge/MCP%20servers-35-orange)
![Skills](https://img.shields.io/badge/technique%20skills-52-blueviolet)

</div>

**HuntMCP** runs an authorized security engagement end to end. One orchestrator
(**HuntBrain**) sends specialist agents to drive real tools (subfinder, httpx, katana,
nuclei, sqlmap, dalfox, ffuf, a headless browser, Burp) through MCP servers. Nothing is
reported until it has been independently reproduced, and every hunt writes back what it
learned.

> [!IMPORTANT]
> **Authorized testing only.** Nothing touches a target without an `engagement.yaml`
> scope file, and every target-touching call is checked against it.
> See [Scope & safety](#scope--safety).

**Jump to:** [How it works](#how-it-works) · [Quick start](#quick-start) ·
[Usage](#usage) · [Scope & safety](#scope--safety) · [Coverage](#vulnerability-coverage) ·
[Docs](#more-docs)

---

## How it works

```mermaid
flowchart LR
    T(["🎯 Target +<br/>engagement.yaml"]) --> HB["🧠 HuntBrain<br/>plans · delegates · merges"]
    K[("📚 Knowledge<br/>RAG · Memory · Lessons")] -.-> HB

    HB --> R1["🔍 Recon<br/>host A"]
    HB --> R2["🔍 Recon<br/>host B"]
    R1 & R2 --> S["🎯 Scan<br/>candidates"]
    S --> C["🔗 Chain<br/>planner"]
    C --> E["💥 Exploit<br/>validate + chain"]
    E --> RP["📝 Report<br/>one file per finding"]
    RP -.->|lessons| K

    classDef brain fill:#6366f1,stroke:#4338ca,color:#fff
    classDef agent fill:#8b5cf6,stroke:#6d28d9,color:#fff
    classDef data fill:#0ea5e9,stroke:#0369a1,color:#fff
    class HB brain
    class R1,R2,S,C,E,RP agent
    class T,K data
```

- **HuntBrain** reads past knowledge for the target and its tech stack, then delegates.
  Independent work, such as recon on two different hosts, runs **in parallel**, with at
  most 3 specialists live at once and no duplicates of the same agent, host and task.
  Dependent steps stay in order: scan needs recon, and exploit needs scan.
- **Specialists** are Claude Code subagents (`.claude/agents/`), each with a locked-down
  tool list. Extra specialists (GraphQL, JWT, OAuth, …) can be added as plain markdown files.
- **Scan only proposes; exploit confirms.** A scanner hit is a *candidate*, and
  exploit-agent must reproduce it (browser execution, OOB callback, two-account replay)
  before it counts.
- **Knowledge layer:** a writeup RAG (public writeups + NVD CVEs), per-target hunt memory,
  and a Lessons Registry that every confirmed finding *and* every false positive writes back to.

| Agent | Does | Main tools |
|---|---|---|
| 🧠 HuntBrain | Orchestrates the engagement | memory, writeup, lessons, case |
| 🔍 Recon | Subdomains, live hosts, crawl, UI walk | subfinder, httpx, katana, nmap, browser |
| 🎯 Scan | Finds candidate vulns | nuclei, sqlmap, dalfox, ffuf, schemathesis |
| 🔗 Chain planner | Combines findings into attack chains (15 templates) | chainer |
| 💥 Exploit | Confirms and escalates findings | browser, idor, oob, Burp, second-opinion |
| 📝 Report | HackerOne/Bugcrowd-ready drafts, never auto-submitted | writeup, case |

---

## Quick start

**Needs:** Python 3.10+, Go, [Claude Code](https://claude.com/claude-code), and one model
API key (Anthropic, OpenAI, DeepSeek, Groq, OpenRouter) or local Ollama.

```bash
git clone https://github.com/ankitsingh015/HuntMCP.git && cd HuntMCP
python3 -m venv .venv && source .venv/bin/activate
for req in mcp-servers/*/requirements.txt; do pip install -r "$req"; done
./scripts/setup-db.sh
```

<details>
<summary><b>Install the security tools</b></summary>

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
# plus nmap from your OS package manager
```

Optional: `./scripts/connect-burp.sh` (Burp Suite MCP) and `./scripts/connect-obscura.sh`.
Both are local-only and can be removed with `--remove`.

</details>

Define the scope, then start an audit against a legal practice target:

```bash
cp engagement.yaml.example engagement.yaml   # set target, in_scope, program_url, authorized_on
claude
> /audit testphp.vulnweb.com
```

---

## Usage

```text
/audit example.com                        full engagement (needs engagement.yaml)
/chain <scan-id>                          chain analysis on scan results
/learn XSS in React apps                  ask the writeup RAG
/ingest --url <url> --title ... --vuln-class XSS   add a writeup to the RAG
/watch start example.com --interval 6     continuous recon diffing
```

Plain language works too: *"HuntMCP audit example.com, quick mode"*.

**Several targets at once:** run `source scripts/new-target-session.sh <target>` in each
terminal before `claude`. Each session then gets its own state under
`data/engagements/<slug>/`.

**Model choice:** the agents use your Claude Code model. Cross-model tools such as
`second-opinion-mcp` pick a provider via `HUNTMCP_MODEL` (or `HUNTMCP_MODEL_<ROLE>`) or a
fallback chain (Anthropic → OpenAI → DeepSeek → Groq → OpenRouter → Ollama).
Preview the result with `python3 mcp-servers/model_gateway.py`.

---

## Scope & safety

- **Scope gate:** a `PreToolUse` hook plus `scripts/check-scope.sh` check every
  target-touching call against `engagement.yaml`. This is a plain rule check, not an LLM
  judgement, so an out-of-scope call is simply blocked.
- **Audit log:** every target-touching call is written to the engagement's
  `audit.jsonl`, the record of what was tried. There is no tool-call count cap; a
  stuck loop of identical calls is caught by the stuck detector instead.
- **Rate limits:** a detected rate limit gets one backoff and retry, and a WAF block is
  reported back to the agent instead of being hammered.
- **State-changing tests** (canary submits, non-GET mutation) only run under a human-written
  `ui-walk-authorized.yaml`. Teardown and report submission always stay with a human.
- **Audit trail:** every call is logged per engagement under `data/engagements/<slug>/`.

---

## Vulnerability coverage

30+ classes across the OWASP WSTG, backed by 52 technique skills (`.claude/skills/`).

| Area | Examples |
|---|---|
| 💉 Injection | SQLi, XSS, SSTI, command injection, XXE |
| 🔑 Auth & session | JWT, OAuth/SAML, MFA/OTP bypass, password-reset poisoning |
| 🚪 Access control | IDOR/BOLA, mass assignment, privilege escalation, GraphQL |
| 🖥️ Server-side | SSRF, LFI, file upload, deserialization, request smuggling, cache poisoning |
| ⚖️ Business logic | Race conditions, workflow bypass, coupon/price abuse |
| ☁️ Infrastructure | Subdomain takeover, cloud buckets, CVE scan, WAF bypass |
| 🔗 Chains | Any combination matching the 15 chain templates |

---

## More docs

| File | What's in it |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Full design, WSTG mapping, every component's build status |
| [CLAUDE.md](CLAUDE.md) | Repo layout, commands, conventions for contributors |
| [engagement.yaml.example](engagement.yaml.example) | Scope file format |
| `backend/` | Optional Go + Postgres/pgvector server for a hosted RAG and memory |

## License

[MIT](LICENSE). Built for authorized security testing only.
