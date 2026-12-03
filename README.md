<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:6366f1,100:8b5cf6&height=180&section=header&text=HuntMCP&fontSize=64&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=Multi-level%20AI%20Agent%20Orchestration%20for%20Authorized%20Bug%20Bounty%20Hunting&descAlignY=58&descSize=16" width="100%" alt="HuntMCP banner"/>

[![CI](https://github.com/ankitsingh015/HuntMCP/actions/workflows/ci.yml/badge.svg)](https://github.com/ankitsingh015/HuntMCP/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Harness](https://img.shields.io/badge/harness-Claude%20Code-purple)
![MCP Count](https://img.shields.io/badge/MCP%20servers-35-orange)
![Skills](https://img.shields.io/badge/technique%20skills-52-blueviolet)
![Model Providers](https://img.shields.io/badge/models-no%20lock--in-yellow)
![Last Commit](https://img.shields.io/github/last-commit/ankitsingh015/HuntMCP?color=blue)

<img src="https://readme-typing-svg.demolab.com/?font=Fira+Code&size=18&pause=1200&color=8B5CF6&center=true&vCenter=true&width=750&lines=Recon+%E2%86%92+Scan+%E2%86%92+Chain+%E2%86%92+Exploit+%E2%86%92+Report;Runs+on+Claude+Code+%2B+MCP;Any+model+provider+%E2%80%94+no+lock-in;Scope-gated.+Self-improving.+For+authorized+testing+only." alt="Typing SVG"/>

</div>

<p align="center">
A single orchestrator (<b>HuntBrain</b>) delegates to specialist agents that drive real
security tools through MCP, validate their own findings before calling anything "confirmed,"
and write back what they learn after every engagement.
</p>

<div align="center">

**New to bug bounty?** Skip to [Quick Start](#quick-start) and run one command against a legal test target.
**Here for the architecture?** Jump to [Architecture](#architecture) for the full agent/data-flow diagram.

</div>

> [!IMPORTANT]
> **For authorized security testing only.** Every engagement is bound to an `engagement.yaml`
> scope file — read [Scope & Authorization](#scope--authorization) before pointing this at anything.

<br>

<div align="center">

[![Why](https://img.shields.io/badge/-Why%20HuntMCP-6366f1?style=for-the-badge)](#why-huntmcp)
[![Features](https://img.shields.io/badge/-Features-8b5cf6?style=for-the-badge)](#features)
[![Architecture](https://img.shields.io/badge/-Architecture-0ea5e9?style=for-the-badge)](#architecture)
[![Quick Start](https://img.shields.io/badge/-Quick%20Start-22c55e?style=for-the-badge)](#quick-start)
[![Usage](https://img.shields.io/badge/-Usage-f59e0b?style=for-the-badge)](#usage)
[![Scope](https://img.shields.io/badge/-Scope%20%26%20Auth-ef4444?style=for-the-badge)](#scope--authorization)
[![Coverage](https://img.shields.io/badge/-Vuln%20Coverage-ec4899?style=for-the-badge)](#vulnerability-coverage)

</div>

<br>

## Why HuntMCP

Most agentic pentest tooling picks one of two extremes: a fixed scan-and-report pipeline
with no real judgment, or a single do-everything LLM loop with no guardrails. HuntMCP sits
in between, on three deliberate decisions:

<table>
<tr>
<td width="33%" valign="top">

**🔬 A validator, not a self-grader**

Scan-agent output is always a *candidate* — nothing is "confirmed" until exploit-agent
independently reproduces it. No hallucinated finding ever reaches a report.

</td>
<td width="33%" valign="top">

**🔒 Safety, structurally enforced**

Scope is checked deterministically, not reasoned about by an LLM — see
[Scope & Authorization](#scope--authorization) for the full mechanism.

</td>
<td width="33%" valign="top">

**📈 Gets better every engagement**

Confirmed findings *and* closed false positives both write back to a Lessons Registry —
the next hunt on a similar stack starts smarter than the last one did.

</td>
</tr>
</table>

---

## Features

| | |
|---|---|
| 🤖 **Multi-Level AI Orchestration** | Level 1 HuntBrain delegates to Level 2 specialists (Recon, Scan, Exploit, Chain-Planner, Report). Not a fixed pipeline — the AI decides what to run next based on what recon actually finds. |
| 🧩 **Claude Code Native** | The agent roster runs as native [Claude Code](https://claude.com/claude-code) subagents (`.claude/agents/`), MCP servers wired through `.mcp.json` + `.claude/settings.json`, skills in `.claude/skills/`, commands in `.claude/commands/`. One source of truth, no dual-stack drift. |
| 🌐 **No Model Lock-In** | `model_gateway.py` resolves a provider per agent role from an explicit override or an automatic fallback chain: Anthropic → OpenAI → DeepSeek → Groq → OpenRouter → local Ollama. Bring whichever API key you have. |
| 🔒 **Scope-Gated by Design** | A deterministic domain check runs before every Tier-2 tool call — see [Scope & Authorization](#scope--authorization). |
| ⚡ **Reactive Rate Limiting** | No blanket per-request delay — `tool_resolver.run_tool()` only reacts when it detects a real block. See [How It Works](#how-it-works). |
| 🧠 **Three-Part Knowledge Layer** | Writeup RAG (ChromaDB + sentence-transformers, learns from public writeups *and* on-demand NVD CVE lookups), Memory DB (SQLite, per-target hunt history), and a self-improving Lessons Registry — structured technique write-back after every confirmed finding *and* every closed false positive. |
| 🔗 **Vulnerability Chaining** | `chainer-mcp` runs a DAG-based planner across 15 chain templates (IDOR+XSS→ATO, SSRF+cloud→credential access, upload+LFI→RCE…) and escalates severity when a chain lands. |
| 🎭 **Authenticated Session Testing** | `browser-mcp` seeds a real headless Chromium with cookies, Bearer tokens, or `localStorage` — test an SPA as a logged-in user, or diff the same page across two roles for an IDOR check. |
| 🔁 **Automated IDOR/BOLA Sweeps** | `idor-mcp` takes a URL template, a list of object IDs, and two identities' credentials, then classifies every pair (protected / leaked / ambiguous) in one pass instead of hand-crafting each curl comparison. |
| 📚 **Curated Payload Library** | 11 hand-reviewed payload sets (`knowledge/payloads/`) and matching wordlists for when nuclei/sqlmap/dalfox's automated pass comes back clean and a human-style bypass is needed. |
| 📝 **Auto-Reporting** | One file per finding (`NN-<severity>-<slug>.md` + a `README.md` index) — never one long combined report a reviewer has to scroll through. PoC, CVSS v3.1 vector, business impact, remediation. |
| 📡 **Continuous Monitoring** | `watch-mcp` diffs subdomains/endpoints over time and flags what's new. |
| 🌍 **Hosted Backend (optional)** | A Go + Postgres/pgvector backend (`backend/`) for teams that want the writeup RAG and hunt memory served centrally instead of local ChromaDB/SQLite. |

---

## Architecture

```mermaid
flowchart TB
    HB["🧠 <b>HuntBrain</b><br/><i>Level 1 — Orchestrator</i><br/>validates engagement.yaml once,<br/>delegates, merges, decides"]

    subgraph L2["Level 2 — Specialists"]
        direction LR
        RECON["🔍 Recon<br/>Agent"]
        SCAN["🎯 Scan<br/>Agent"]
        EXPLOIT["💥 Exploit<br/>Agent"]
        CHAIN["🔗 Chain<br/>Planner"]
        REPORT["📝 Report<br/>Agent"]
        DYN["⚡ Dynamic<br/>Specialists"]
    end

    subgraph KL["Knowledge Layer"]
        direction LR
        RAG[("📚 Writeup RAG<br/>ChromaDB")]
        MEM[("🗄️ Memory DB<br/>SQLite")]
        LESSONS[("🎓 Lessons<br/>Registry")]
    end

    HB --> RECON & SCAN & EXPLOIT & CHAIN & REPORT & DYN
    RECON -.-> KL
    SCAN -.-> KL
    EXPLOIT -.-> KL
    HB -.-> KL

    classDef brain fill:#6366f1,stroke:#4338ca,color:#fff,font-weight:bold
    classDef specialist fill:#8b5cf6,stroke:#6d28d9,color:#fff
    classDef knowledge fill:#0ea5e9,stroke:#0369a1,color:#fff
    class HB brain
    class RECON,SCAN,EXPLOIT,CHAIN,REPORT,DYN specialist
    class RAG,MEM,LESSONS knowledge
```

*Dynamic specialists (GraphQL, JWT, OAuth, Cloud…) spawn on demand when HuntBrain detects
relevant technology — plain markdown files with locked-down tool access, not persistent
processes. Claude Code drives the MCP servers and knowledge layer underneath; the
orchestration layer on top is the `.claude/agents/` roster.*

Every Tier-2 tool call (anything that touches the live target) runs through the same
deterministic gate, regardless of which specialist calls it:

```mermaid
flowchart LR
    A["Tool call<br/>requested"] --> B{"check-scope.sh<br/>in engagement.yaml?"}
    B -- "no" --> X["🚫 blocked<br/>no LLM reasoning"]
    B -- "yes" --> C["run_tool()"]
    C --> D{"classify_block()"}
    D -- "rate limit" --> E["backoff + retry<br/>once"]
    D -- "WAF / bot check" --> F["surface to agent<br/>for bypass escalation"]
    D -- "clean" --> G["✅ result returned"]

    classDef ok fill:#22c55e,stroke:#15803d,color:#fff
    classDef block fill:#ef4444,stroke:#b91c1c,color:#fff
    classDef warn fill:#f59e0b,stroke:#b45309,color:#fff
    class G ok
    class X block
    class E,F warn
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design, WSTG methodology mapping, and
phase-by-phase build status.

---

## Quick Start

<details open>
<summary><b>1. Prerequisites</b></summary>

- Python 3.10+ (3.12 used in CI)
- Go tools: `subfinder`, `httpx`, `nuclei`, `katana`, `ffuf`, `dalfox`, plus `nmap`
- At least one model provider API key (Anthropic, OpenAI, DeepSeek, Groq, OpenRouter) — or a local Ollama install
- [Claude Code](https://claude.com/claude-code) — the harness that loads `.mcp.json`, `.claude/agents`, `.claude/skills`, `.claude/commands` and the scope-gate hook

</details>

<details open>
<summary><b>2. Install</b></summary>

```bash
git clone https://github.com/ankitsingh015/HuntMCP.git
cd HuntMCP

# Python deps — install per MCP server you plan to use, e.g.:
python3 -m venv .venv && source .venv/bin/activate
for req in mcp-servers/*/requirements.txt; do pip install -r "$req"; done

# Security tools (Go)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
# nmap via your OS package manager (apt/brew/...)

# Obscura / Burp Suite integration: both optional, see "How It Works" below.

# Initialize local databases
./scripts/setup-db.sh
```

</details>

<details open>
<summary><b>3. Pick a model provider</b></summary>

```bash
export ANTHROPIC_API_KEY=sk-...   # or OPENAI_API_KEY / DEEPSEEK_API_KEY / etc.
./scripts/select-model.sh
```

</details>

<details open>
<summary><b>4. Define your engagement — required before any agent touches a target</b></summary>

```bash
cp engagement.yaml.example engagement.yaml
$EDITOR engagement.yaml   # set target, in_scope, program_url, authorized_on
```

</details>

<details open>
<summary><b>5. Run it</b></summary>

```bash
# Verify setup with Claude Code
claude
> /audit testphp.vulnweb.com
```

</details>

---

## Usage

Run inside a Claude Code session. The slash commands live in `.claude/commands/`;
HuntBrain and every Level 2 specialist are registered as native subagents
(`.claude/agents/*.md`) with locked-down tool allowlists, spawned automatically as the
engagement progresses.

```bash
claude
> /audit example.com        # full autonomous audit (requires engagement.yaml for the target)
> /chain <scan-id>           # vulnerability chaining analysis
> /ingest <url> --url ... --title ... --vuln-class XSS --tech React
> /learn XSS in React apps   # query the writeup RAG
> /watch start example.com --interval 6    # continuous monitoring
```

You can also just ask HuntBrain in natural language ("HuntMCP audit example.com",
"...--quick for recon + nuclei only").

**Running multiple targets at once?** `source scripts/new-target-session.sh <target>` in each
terminal before launching `claude` gives that session its own isolated active-engagement
pointer — no target's state or narration bleeds into another's. `scripts/switch-engagement.sh
sessions` lists a ready-to-copy command for every target you've already started.

---

## Scope & Authorization

> [!WARNING]
> Nothing runs against a target without `engagement.yaml` (gitignored — this file names a real
> target and stays local).

HuntBrain validates it **once** at the start of an engagement; every subsequent Tier-2 action
(recon/scan/exploit) then runs the cheap, deterministic `scripts/check-scope.sh <host>` before
touching that host — no LLM call, no per-action re-validation, no way to silently wander out of
scope either. See `engagement.yaml.example` for the format.

**Multiple targets, one machine:** `scripts/switch-engagement.sh set <target>` puts
`engagement.yaml` (and `budget.json`/`work-registry.json`/`findings-seen.json`) under
`data/engagements/<slug>/` instead of the repo root — HuntBrain runs this automatically at
Phase 0. Pausing one target to start another is just `set <other-target>`; the paused target's
state sits untouched until you `set` back to it. For genuinely **concurrent** sessions across
separate terminals, see `scripts/new-target-session.sh` above — it isolates the active-pointer
itself, not just the on-disk state. `scripts/switch-engagement.sh list` shows every target with
state on disk.

---

## How It Works

### The HuntBrain Decision Loop

```mermaid
flowchart TD
    S1["1️⃣ TARGET IN<br/>parse target, validate<br/>engagement.yaml once"]
    S2["2️⃣ LESSONS + MEMORY<br/>read_lessons() + query<br/>Memory DB for this target"]
    S3["3️⃣ RAG QUERY<br/>what techniques work<br/>for this tech stack?"]
    S4["4️⃣ RECON<br/>subfinder → httpx →<br/>katana → nmap"]
    S5["5️⃣ SCAN<br/>nuclei → sqlmap →<br/>dalfox → ffuf"]
    S6["6️⃣ CHAIN<br/>chain-planner flags<br/>exploitable combinations"]
    S7["7️⃣ VALIDATE + EXPLOIT<br/>exploit-agent confirms candidates<br/>and executes flagged chains"]
    S8["8️⃣ REPORT<br/>HackerOne/Bugcrowd-ready<br/>submission, one file per finding"]

    S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7 --> S8

    classDef step fill:#1e1b4b,stroke:#8b5cf6,color:#e0e7ff
    class S1,S2,S3,S4,S5,S6,S7,S8 step
```

Rate limiting and blocking are handled reactively inside `tool_resolver.run_tool()`, not as a
separate loop step — a detected rate limit gets one backoff-and-retry; a WAF/bot-detection
block is surfaced to the agent instead of just waiting it out.

### Learning from Writeups (RAG)

No model fine-tuning. Retrieval-Augmented Generation instead:

| Method | Frequency | Source |
|--------|-----------|--------|
| Manual | On-demand | `scripts/ingest-writeup.sh --url ...` or `/ingest` command |
| Cron | Configurable | `scripts/cron-fetch.sh` — HackerOne Hacktivity, GitHub writeup repos, blogs |
| CVE lookup | On-demand, per fingerprinted product | `scripts/fetch-cves.sh <keyword>` or `writeup-mcp`'s `fetch_cves(keyword)` tool — pulls from NVD, auto-embeds, idempotent |

Each writeup is chunked, embedded via `sentence-transformers`, and stored in ChromaDB. Agents
query this before testing any vulnerability class, retrieving proven techniques from similar
targets — plus whatever the Lessons Registry has learned from *this* project's own past
engagements.

### Multi-Level Agent System

| Level | Agent | Responsibility | Key MCP Tools |
|:-:|---|---|---|
| 1 | 🧠 **HuntBrain** | Orchestrator — delegates, merges, decides | `memory-mcp`, `writeup-mcp`, `lessons-mcp` |
| 2 | 🔍 **Recon Agent** | Asset discovery | `subfinder-mcp`, `httpx-mcp`, `katana-mcp`, `nmap-mcp` |
| 2 | 🎯 **Scan Agent** | Vulnerability detection | `nuclei-mcp`, `sqlmap-mcp`, `dalfox-mcp`, `ffuf-mcp` |
| 2 | 💥 **Exploit Agent** | Validation + chaining | `chainer-mcp`, `browser-mcp`, `idor-mcp`, `oob-mcp` |
| 2 | 🔗 **Chain Planner** | DAG-based chain analysis | `chainer-mcp`, `memory-mcp`, `writeup-mcp` |
| 2 | 📝 **Report Agent** | Report generation | `writeup-mcp` |
| 2 | ⚡ **Dynamic specialists** | GraphQL, JWT, OAuth, Cloud, etc. | Spawned on demand, scoped per-task |

Two optional, enhancement-tier integrations — Burp Suite and
[Obscura](https://github.com/h4ckf0r0day/obscura) — extend the agents above
(Burp via exploit-agent; Obscura is in no agent's `tools:` list, agents use `browser-mcp`); everything built
runs entirely on the open-source tool chain without either. Each is a personal, local-only MCP
registration (never forced on a clone), wired up with one command:

```bash
# Burp Suite (Repeater/Collaborator, 27 tools) -- install the "MCP Server" BApp first, then:
./scripts/connect-burp.sh          # or --remove to undo

# Obscura (lighter/faster headless-browser alternative to browser-mcp, ~32 tools)
./scripts/connect-obscura.sh       # or --remove to undo
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for what each integration adds, how it's scope-gated,
and why it stays outside `tool_resolver.py`'s shared budget/audit path.

---

## Model Providers

Set an explicit override (a provider name, not a model string — the gateway picks each
provider's default model), or let the fallback chain pick automatically:

```bash
# Global override — every agent role uses this
export HUNTMCP_MODEL=deepseek

# Per-role override — only the exploit agent uses this
export HUNTMCP_MODEL_EXPLOIT=anthropic

# Local/self-hosted model via Ollama — including a fine-tuned one
export HUNTMCP_MODEL=ollama
export HUNTMCP_LOCAL_MODEL=my-qlora-finetune   # defaults to whiterabbitneo if unset

# No override set → model_gateway.py walks the chain:
# Anthropic → OpenAI → DeepSeek → Groq → OpenRouter → local Ollama
python3 mcp-servers/model_gateway.py        # read-only preview of what would be used
```

Claude Code subagents pin their own harness model in each `.claude/agents/*.md` file's
frontmatter (`model: sonnet` / `opus` / `inherit`). The gateway and the overrides above drive
the **cross-model tooling** — `second-opinion-mcp`'s independent review and `research_manifest`'s
provider selection — where every provider is fair game regardless of the harness model.

---

## Vulnerability Coverage

HuntMCP tests 30+ vulnerability classes across the OWASP Web Security Testing Guide (WSTG)
methodology, backed by 52 technique skills covering everything from low-hanging fruit to
deep-cut, disclosed-report-derived edge cases:

| Category | Classes | Primary Tooling |
|---|---|---|
| 💉 **Injection** | SQLi, XSS, SSTI, Command Injection, LDAP, XPath, XXE | `sqlmap`, `dalfox`, `nuclei` |
| 🔑 **Authentication** | Auth Bypass, JWT Attacks, OAuth Abuse, SAML, OTP Bypass, Session Fixation, Password Reset Poisoning | nuclei templates, curated payload library |
| 🚪 **Authorization** | IDOR, Mass Assignment, Privilege Escalation, API Auth Bypass, CORS, GraphQL Bypass | `idor-mcp`, `ffuf`, curated payload library |
| ⚖️ **Business Logic** | Race Conditions, Negative Values, Workflow Bypass, Coupon Abuse | manual verification, exploit-agent |
| 🖥️ **Server-Side** | SSRF, LFI/RFI, File Upload, Deserialization, Prototype Pollution, HTTP Smuggling, Cache Poisoning | `nuclei`, curated payload library |
| ☁️ **Infrastructure** | Subdomain Takeover, S3/Cloud Buckets, Security Headers, CVE Scan, WAF Bypass, TLS/SSL | `nuclei`, `subfinder`, `nmap` |
| 🔗 **Chained** | Any combination the chain-planner's 15 DAG templates recognize | `chainer-mcp` |

---

<div align="center">

## License

[MIT](LICENSE) — use freely, adapt for your project, no attribution required.

<br>

*Built on Claude Code + MCP · For authorized security testing only*

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:8b5cf6,100:6366f1&height=100&section=footer" width="100%"/>

</div>
