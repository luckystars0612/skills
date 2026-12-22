# Custom Skills Collection

A curated collection of custom agent skills for specialized, recurring tasks,
installable into **Claude Code**, **Qwen Code** and **MiniMax Code (`mcode`)**. Each skill is a
self-contained package of instructions, reference material, and helper scripts
that the agent can invoke on demand.

The repo is laid out as a drop-in skills library: clone it, run the installer for
your host (or copy individual sub-directories into its skills folder), and the
matching skill becomes available via the `Skill` tool or the `/<skill-name>`
slash syntax.

---

## Install

Run the installer for your host from the repo root. A skill is any top-level
directory containing a `SKILL.md`, so new skills are picked up automatically.

### Claude Code

Skills go to `~/.claude/skills/<name>/` and slash commands to `~/.claude/commands/`.

**Linux / macOS**
```bash
./install.sh            # or: ./install.sh --dry-run
```

**Windows (PowerShell)**
```powershell
.\install.ps1           # or: .\install.ps1 -DryRun
# if execution is blocked:  powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Both honor `CLAUDE_HOME` to target a non-default location (default `~/.claude`), skip
`commands/README.md`, and overwrite any existing copy of a skill. Start a new Claude Code
session afterward to load them.

### Qwen Code

```bash
./install-qwen.sh           # or: ./install-qwen.sh --dry-run
```
```powershell
.\install-qwen.ps1          # or: .\install-qwen.ps1 -DryRun
```

Installs into `~/.qwen/skills/` and `~/.qwen/commands/` (override with `QWEN_HOME`).
Qwen Code reads the same format but does not look in `~/.claude`, so run both installers
if you use both. Start a new `qwen` session afterward.

### MiniMax Code (`mcode`)

```bash
./install-mcode.sh          # or: ./install-mcode.sh --dry-run
```
```powershell
.\install-mcode.ps1         # or: .\install-mcode.ps1 -DryRun
```

Installs into `~/.minimax/skills/<name>/` (override with `MINIMAX_HOME` or
`MINIMAX_DATA_DIR`). Start a new `mcode` session; `/skills` lists them and each one
is invocable as `/<skill-name>`.

mcode *also* auto-discovers foreign skill directories, so a Claude Code install is
already visible to it. Discovery roots, in precedence order (ranked by root kind
first, then by numeric priority):

| Root | Source id | Kind (rank) | Priority |
| --- | --- | --- | --- |
| `<workspace>/.minimax/skills` | `workspace-minimax` | workspace (1) | 65 |
| `<workspace>/.claude/skills` | `workspace-cc` | workspace (1) | 60 |
| `<workspace>/.agents/skills` | `workspace-agents` | workspace (1) | 55 |
| `~/.minimax/agents/<agent>/skills` | `agent-user` | agent (2) | 100 |
| `~/.claude/skills` | `user-cc` | user (3) | 40 |
| `~/.codex/skills` | `user-codex` | user (3) | 35 |
| `~/.agents/skills` | `user-agents` | user (3) | 30 |
| `~/.minimax/skills` | `user-global` (native) | global (3) | 0 |
| `~/.minimax/.builtin-skills` | seeded built-ins | builtin (4) | 20 |

Workspace roots walk up to the git root. Same-named skills are de-duplicated —
one winner per name, the rest shadowed — so with both installers run, the
`~/.claude/skills` copy (user, 40) shadows the `~/.minimax/skills` one (global, 0).
Harmless when both are installed from this repo, since the contents are identical.
Discovery is controlled by `skills.external` in `$MINIMAX_DATA_DIR/config.yaml`
(all sources enabled by default):

```yaml
skills:
  external:
    enabled: true
    walkUp: true
    sources:
      user-cc: { enabled: true, priority: 40 }
```

Installing natively is what keeps the skills working with `skills.external.enabled: false`,
or on a machine with no Claude Code at all.
mcode has **no user-level `commands/` directory** — a skill's `commands/*.md` files are
copied along but only the skill's own `/<name>` invocation is wired up there.

---

## Repository Layout

```
.
├── README.md                       # You are here
├── install.sh / install.ps1        # Install into Claude Code (~/.claude)
├── install-qwen.sh / .ps1          # Install into Qwen Code (~/.qwen)
├── install-mcode.sh / .ps1         # Install into MiniMax Code (~/.minimax)
└── <skill-name>/                   # One sub-directory per skill
    ├── SKILL.md                    # Required: skill frontmatter + instructions
    ├── scripts/                    # Optional: helper scripts / parsers
    ├── references/                 # Optional: detailed reference docs
    └── examples/                   # Optional: sample inputs / outputs
```

Every top-level sub-directory is a complete, installable unit. Move it, rename it,
    or ship just the pieces that match the task.

---

## Available Skills

### [picus-threat-yaml](picus-threat-yaml/) — Custom threats for Picus SCV

Author, validate, and package custom threat YAML files for the **Picus Security
Continuous Validation (SCV)** Threat Library.

**Triggers on**
- *"create a custom threat"*, *"write a threat.yaml"*, *"build a threat archive"*
- *"define attack campaigns"*, *"configure objectives / actions"*
- *"set MITRE ATT&CK tactics / techniques"*
- *"configure remote files or play_processes"*
- *"package a custom threat for Picus SCV"*
- Any Picus-specific question: modules, categories, UKC phases, result
  conditions, accepted field values
- Conversion from **Splunk SPL**, **Sigma rule**, or plain-text goal into an
  import-ready Picus campaign

**What it does**
- Guides the user through module selection (Endpoint, Network, Email, Web/Cloud,
  File-Download, etc.)
- Drafts `threat.yaml` with the correct schema, MITRE mappings, and result
  conditions
- Auto-detects whether the input is SPL / Sigma / plain-text and routes
  through the right parser
- Validates required fields, file-path consistency, and result-condition
  references
- Packages the threat as a ZIP archive ready for Picus SCV import
- Web Application threats: after import, sets every action's keyword to
  `("page<display_id>")` with `scripts/fix_web_keywords.py` (Picus fills
  `{PICUSID}` with the action's display_id, which only exists once the action
  is created) — see `references/web-keyword-fix.md` for what an edit loses

**Quick start**
```bash
# Show the skill instructions
cat picus-threat-yaml/SKILL.md

# Browse parser reference docs
ls picus-threat-yaml/references/parsers/
ls picus-threat-yaml/references/modules/

# Look at the example inputs
ls picus-threat-yaml/examples/
```

See [picus-threat-yaml/SKILL.md](picus-threat-yaml/SKILL.md) for the full
workflow.

---

### [cve-hunt](cve-hunt/) — Find new CVEs by attacking the boundary of an existing fix

Advisory-driven hunt for **new** vulnerabilities in a framework/library —
variants, incomplete fixes, and patch bypasses of an existing CVE — then prove
them **live in Docker** and package a submittable report. Distinct from a generic
code audit: it starts from a published fix (the guard reveals the primitive and
the boundary the maintainers assumed safe) and attacks where that assumption is
wrong. `disable-model-invocation: true` — invoke explicitly.

**Triggers on**
- *"find a new CVE / 0-day"*, *"bypass this patch"*, *"is this fix complete"*
- *"variant analysis"*, *"incomplete-fix / patch bypass"*
- *"reproduce and report a framework RCE / auth-bypass / SSTI"*

**What it does**
- Studies recent advisories + reads the actual fix code; confirms the current tip
- Generates falsifiable, boundary-focused hypotheses (guard gated on the wrong
  condition or tree-shaken out, sibling path unguarded, allowlist too narrow,
  normalization mismatch, secret-less hash ≠ auth, ineffective mitigation, SSTI)
- **Requires live Docker reproduction** before any finding is claimed; records the
  hypotheses that die
- Re-proves with the real mainstream library, locks the affected-version range
  (verified vs inferred), and packages: from-scratch `docker-compose`,
  dependency-free `exploit.py`, screen recording, self-contained zip, and an
  `ADVISORY.md` draft the human submits (never auto-posted upstream)

**Slash commands** (in [cve-hunt/commands/](cve-hunt/commands/))
- `/cve-hunt <target> [CVE/subsystem]` — the full hunt
- `/cve-matrix <poc-dir> <pkg> <versions…>` — build+exploit sweep → affected-range matrix
- `/cve-package <poc-dir>` — package a confirmed finding for submission

**Quick start**
```bash
cat cve-hunt/SKILL.md                 # the methodology
ls cve-hunt/templates/                # Dockerfile, docker-compose, exploit.py, version-sweep.sh, ADVISORY.md, ...
cp cve-hunt/commands/*.md ~/.claude/commands/   # enable the slash commands (skip README.md)
```

See [cve-hunt/SKILL.md](cve-hunt/SKILL.md) for the full workflow.

---

### [win-lpe-hunt](win-lpe-hunt/) — Hunt Windows LPE via binary analysis + hypothesis generation

Find **local privilege escalation** in Windows SYSTEM services, antivirus/EDR agents,
vendor updaters, profile/logon services, installers, and kernel drivers. Encodes the
confused-deputy bug class — *a privileged process does a file/registry op on a
user-influenceable path, and the user controls the namespace underneath it* — and turns a
target binary into many falsifiable hypotheses, each pairing a privileged op × a redirect
primitive × a race-win × a SYSTEM conversion.

**Triggers on**
- *"find LPE / privilege escalation in this binary"*, *"audit this SYSTEM service / AV / updater / driver"*
- *"give me new LPE ideas from this target"*, *"is this file op exploitable"*
- Any Windows binary that runs as SYSTEM/admin and touches user-controlled paths

**What it does**
- Opens the binary with the `idalib` IDA MCP and maps the surface: privileged file/registry
  ops, the **presence/absence of impersonation** around each (the fastest tell), attacker-input
  data-flow to path sinks, and weak-DACL named sections
- Emits **5–8+ ranked, falsifiable hypotheses** — each with an evidence line, a kill condition,
  the cheapest disproof, and a rank — then kills the cheap ones statically
- Confirms survivors dynamically with Procmon; prefers the deterministic **Cloud Filter
  (cfapi) FETCH_DATA race oracle** over oplocks
- Converts the primitive to SYSTEM, runs validation gates, and writes an impact-first report.
  Reproduced-or-it-didn't-happen; VERIFIED vs INFERRED on every claim; VM-only detonation

**Slash command** (in [win-lpe-hunt/commands/](win-lpe-hunt/commands/))
- `/win-lpe-hunt <binary | product | "survey my box"> [subsystem]` — the full hunt

**Quick start**
```bash
cat win-lpe-hunt/SKILL.md                 # the six-phase loop
cat win-lpe-hunt/references/PRIMITIVES.md # privileged ops, redirects, race-wins, conversions + idalib queries
cat win-lpe-hunt/references/HYPOTHESIS_TEMPLATE.md   # format + worked example + starter hypotheses
cp win-lpe-hunt/commands/*.md ~/.claude/commands/    # enable the slash command
```

See [win-lpe-hunt/SKILL.md](win-lpe-hunt/SKILL.md) for the full workflow.

---

### [vm-escape-hunt](vm-escape-hunt/) — Hunt hypervisor guest-to-host escapes via device-emulation analysis + hypothesis generation

Find **guest-to-host escapes** in a Type-2 hypervisor's virtual-device emulation —
primarily VMware Workstation/Fusion's `vmware-vmx`, and the same bug class in
VirtualBox/QEMU/Hyper-V device models. Encodes the modern escape recipe — *a
guest-controllable virtual device or backchannel makes the host VMM process do a memory
operation sized/indexed by guest data (descriptor counts, scatter-gather lengths, ring
indices, packet fields) without correctly bounding it* — and turns a target device into
many falsifiable hypotheses, each pairing an attack-surface device × a bug primitive × an
info-leak × a control-flow hijack. Distilled from the public Pwn2Own record (Synacktiv
PVSCSI CVE-2025-41238, Theori/NCC Bluetooth chains, the UHCI/URB lineage, VMSA-2025-0013).

**Triggers on**
- *"find a VM escape / guest-to-host escape in this hypervisor"*, *"audit device X of vmware-vmx"*
- *"diff this VMSA / CVE"*, *"give me new VMware escape ideas"*, *"is this device handler exploitable"*
- `vmware-vmx.exe`, a device backend name (PVSCSI, vmxnet3, UHCI, SVGA, VMCI, Bluetooth), a
  VirtualBox/QEMU device model, or "survey vmware-vmx"

**What it does**
- Opens the VMM binary with the `idalib` IDA MCP and maps the **four ingredients** per
  device: the guest→host entry point (PIO/MMIO/DMA/backchannel), the sized/indexed memory
  op, the missing/incorrect bound, and the leak/lifetime bug
- Emits **5–8+ ranked, falsifiable hypotheses** — each with an evidence line, a kill
  condition, the cheapest disproof, and a rank — then kills the cheap ones statically
- Confirms survivors dynamically in WinDbg (attach to `vmware-vmx`, break on the handler,
  identify the corrupted chunk's LFH bucket)
- Chains **leak → LFH grooming (shaders/URBs, ping-pong, backdoor timing side-channel) →
  callback-pointer hijack → CFG-whitelisted-gadget → WinExec** to host RCE.
  Reproduced-or-it-didn't-happen; two-bugs-not-one (leak + corruption); VERIFIED vs
  INFERRED on every claim; escapes detonated only on a research host the user owns

**Slash command** (in [vm-escape-hunt/commands/](vm-escape-hunt/commands/))
- `/vm-escape-hunt <vmware-vmx | device name | VMSA/CVE | "survey vmware-vmx"> [device backend]` — the full hunt

**Quick start**
```bash
cat vm-escape-hunt/SKILL.md                            # the six-phase loop
cat vm-escape-hunt/references/ATTACK_SURFACE.md        # device taxonomy + idalib queries + historical arc
cat vm-escape-hunt/references/EXPLOIT_PRIMITIVES.md    # leak → LFH groom → hijack → CFG-bypass toolkit
cat vm-escape-hunt/references/HYPOTHESIS_TEMPLATE.md   # format + 2 worked examples + starter hypotheses
cp  vm-escape-hunt/commands/*.md ~/.claude/commands/   # enable the slash command
```

See [vm-escape-hunt/SKILL.md](vm-escape-hunt/SKILL.md) for the full workflow.

---

### [fw-iot-hunt](fw-iot-hunt/) — Hunt high/critical bugs in IoT/OT firmware

Find **remote/root vulnerabilities in embedded firmware** — routers, NAS, cameras,
gateways, industrial devices — by binary + source analysis and emulation. Encodes the
recurring embedded target model: *a root network daemon turns attacker input
(HTTP/JSON-RPC/ubus/CWMP/UPnP/UDP/NVRAM) into a privileged operation without validating
it or without enforcing auth*. Distilled from reproduced findings (D-Link unauth
auth-bypass + file-write, TerraMaster TOS Go-daemon unauth root RCE, Cudy TR3000 app-RPC
root command injection).

**Triggers on**
- *"find bugs / RCE in this firmware"*, *"audit this router/NAS/camera image"*
- *"extract and analyze this firmware"*, *"emulate this device and exploit it"*
- Any firmware blob, embedded web server, RPC/ubus/CWMP/UPnP surface, or "find a firmware worth auditing"

**What it does**
- Picks a **LATEST/LTS** target (never EOL); favors less-fuzzed / newer surface over
  saturated flagship web stacks
- Extracts the rootfs (SquashFS/UBI/JFFS2/CramFS, vendor-obfuscated variants, obfuscated
  Lua, RTOS monolith, Go/Node backends) and confirms the version
- Maps the root network daemons with the `idalib` IDA MCP: input sources, privileged
  sinks (cmd-exec / overflow / format-string / file-write / SSRF), input→sink taint, and
  **auth reachability** (missing-return, per-controller gap, trust-on-first-use)
- Emits **5–8+ ranked, falsifiable hypotheses**, then **disclosure-checks before claiming
  novelty** (novel vs known-unpatched-in-latest vs duplicate — a mandatory gate)
- Confirms survivors on a running device — **FirmAE full-system** or **qemu-user+chroot**
  daemon-stack bring-up — proving the primitive (root marker / controlled crash / on-disk
  artifact). Reproduced-or-it-didn't-happen; VERIFIED vs INFERRED; never auto-submit

**Slash command** (in [fw-iot-hunt/commands/](fw-iot-hunt/commands/))
- `/fw-iot-hunt <firmware | vendor+model | rootfs | "find a firmware to audit"> [component]` — the full hunt

**Quick start**
```bash
cat fw-iot-hunt/SKILL.md                      # the six-phase loop
cat fw-iot-hunt/references/EXTRACTION.md      # unpacking recipes + vendor-obfuscation traps
cat fw-iot-hunt/references/BUG_CLASSES.md     # the classes + 3 worked case studies + idalib queries
cat fw-iot-hunt/references/EMULATION.md       # FirmAE + qemu-user/chroot + gotchas
ls  fw-iot-hunt/templates/                    # stack_emulate.sh, ADVISORY.md
cp  fw-iot-hunt/commands/*.md ~/.claude/commands/   # enable the slash command
```

See [fw-iot-hunt/SKILL.md](fw-iot-hunt/SKILL.md) for the full workflow.

---

### [byovd-killer](byovd-killer/) — Turn a vulnerable driver into an AV/EDR process killer

Reverse a signed Windows kernel driver into a working **BYOVD** (Bring Your Own Vulnerable
Driver) AV/EDR killer — or decide which driver to hunt next. Encodes the target model distilled
from the `BlackSnufkin/BYOVD` collection (24 reproduced killers + its A–Z methodology): *a signed
third-party driver exposes a kernel primitive — a process-terminate IOCTL, a handle-table stomp,
arbitrary memory R/W, a controlled kernel function call, a kernel-mode file or registry operation,
or the teardown of a kernel callback — to a user-mode caller with weak or absent authorization, and
it's repurposed to kill or neuter a PPL/EDR product user mode can't touch, because the action runs
in ring 0 under the driver's signature.*

**Triggers on**
- *"is this driver a process killer"*, *"reverse this .sys into a BYOVD"*, *"build an EDR killer from this driver"*
- *"map the IOCTL dispatch / find the kill IOCTL"*, *"write a byovd-lib DriverConfig for this driver"*
- *"which driver type should we do next"*, *"find me a fresh target"*, *"is this worth pursuing"*
- A `.sys` path, a driver/product name, or a LOLDrivers entry; extending the BYOVD repo with a new `*-Killer`

**What it does**
- **Picks the target** when none was handed over: count primitives not drivers, run the saturation
  check (another physical-memory driver adds a filename, not a result), apply the freshness gate
  (validly signed, absent from LOLDrivers *and* the MS block list), and name a missing primitive
  class plus concrete hunting grounds
- **Import-screens** the driver for **all seven primitive classes** in one pass — one grep over the
  `.sys` classes a whole directory before IDA is opened
- Reverses the **six-step dispatch chain** (DriverEntry → device/symlink → MajorFunction table →
  IOCTL handler → the dangerous sink) with idalib, extracting the three facts a killer needs —
  **device path `\\.\X`**, **IOCTL/command code**, **input-buffer PID offset/width/encoding** —
  plus the **auth gap**, each VERIFIED against the binary
- **Beats the five load/auth gates** between a reachable sink and a landed IOCTL: block list vs the
  vendor's own installed driver, device SDDL, caller image-hash validation (handle theft from the
  vendor's trusted process), argument validation (address blocklists, mapping-API choice vs 24H2's
  `MiShowBadMapper`, weak index bounds, incomplete CVE fixes), and load telemetry
- **Classifies the primitive** into the class that decides the PoC shape: **Tier 1** direct kill
  IOCTL (thin `byovd-lib` `DriverConfig`) · **Tier 2** handle/object stomp · **Tier 3** memory R/W
  (physical, kernel-VA, or PCI→device-DMA) → data-only Shadow-SSDT hijack or Win32k-stub shellcode ·
  **Tier 4** controlled kernel function call (HVCI-safe, no SSDT race) · **Tier 5** kernel file
  delete/rename (reboot-persistent, no memory written) · **Tier 6** kernel registry write ·
  **Tier 7** callback/minifilter teardown. Tiers 4–7 are usually *cheaper* than Tier 3, not harder
- **Builds** the killer (workspace member or standalone) and **validates on a VM** — kills a benign
  target first, then the EDR/Defender process; reports PPL/HVCI behavior honestly.
  Reproduced-or-it-didn't-happen; VERIFIED vs INFERRED; VM-only detonation (it disables security software)

**Slash command** (in [byovd-killer/commands/](byovd-killer/commands/))
- `/byovd-killer <.sys | driver/product | LOLDrivers entry | "what next?"> [IOCTL/subsystem]` — the full reverse→build→validate

**Quick start**
```bash
cat byovd-killer/SKILL.md                            # the six-phase loop
cat byovd-killer/references/TARGET_SELECTION.md      # which driver to hunt next + the one-command import grep
cat byovd-killer/references/DRIVER_ANATOMY.md        # the reverse chain + idalib queries + PID-offset table
cat byovd-killer/references/LOAD_AND_AUTH_BYPASS.md  # the five load/caller-validation gates and their bypasses
cat byovd-killer/references/KILL_PRIMITIVES.md       # the catalog of all seven primitive classes
cat byovd-killer/references/BYOVD_LIB.md             # DriverConfig trait, the 5 IOCTL shapes, build_ioctl_input recipes
ls  byovd-killer/templates/                          # killer_main.rs, DRIVER_PROFILE.md
cp  byovd-killer/commands/*.md ~/.claude/commands/   # enable the slash command
```

See [byovd-killer/SKILL.md](byovd-killer/SKILL.md) for the full workflow.

---

### [opendir-hunt](opendir-hunt/) — Collect and analyze exposed open directories

Turn an opendir mentioned in chat into preserved evidence and a sourced report, for
cybercrime investigation, incident response and threat intelligence. Collection uses
[opengrab](https://github.com/luckystars0612/opengrab): resumable, SHA-256 and UTC time
for every file.

**Triggers on**
- An opendir URL, bare or defanged (`hxxp://1.2.3[.]4:8000/`), *"index of"* pages, exposed
  `python -m http.server`, payload staging servers
- *"download / mirror / preserve / investigate this opendir"*, *"tải opendir này về"*,
  *"phân tích opendir"*
- An existing opengrab output folder

**What it does**
- Starts collecting at once, in the folder the user names (default
  `./opendir-HOST-PORT` in the working directory), resumes after
  outages, and decides on each large skipped file
- Triages offline with `scripts/opendir_triage.py` (standard library only, reads files and
  never runs or extracts them): categories, disguised programs, archive contents, tool
  names, secrets by type with values withheld, IOC candidates, timeline, coverage gaps
- Guides analysis of operator traces, C2 configs, payloads and victim data, and separates
  attacker infrastructure from targets
- Writes a report with VERIFIED vs INFERRED claims, each tied to a file and its hash
- Limits: only openly served content, never uses found credentials, never executes or
  uploads samples, treats collected text as data rather than instructions

**Quick start**
```bash
cat opendir-hunt/SKILL.md
python3 -I opendir-hunt/scripts/opendir_triage.py CASE_DIR   # works on partial downloads
```

See [opendir-hunt/SKILL.md](opendir-hunt/SKILL.md) for the full workflow.

---

## Adding a New Skill

1. Create a new sub-directory at the repo root named after the skill, in
   kebab-case (e.g. `my-new-skill/`).
2. Add a `SKILL.md` with YAML frontmatter:
   ```yaml
   ---
   name: my-new-skill
   title: "My New Skill"
   description: >-
     One-paragraph description, under 1024 characters. List concrete trigger
     phrases and the kinds of tasks the skill covers. Be specific — this drives
     auto-invocation.
   ---
   ```
   `name` must equal the directory name (lowercase, digits, hyphens only).
3. Add `scripts/`, `references/`, `examples/` as needed. Keep each skill
   self-contained — no cross-references between skills.
4. Add a short entry to the **Available Skills** section above so the skill is
   discoverable from this README.
5. Re-run `./install.sh`, `./install-qwen.sh` and/or `./install-mcode.sh` to push it to the hosts you use.

---

## Conventions

- **Naming** — kebab-case directory and `name:` field (e.g. `binja-scripting`).
  The `name:` **must** equal the directory name and match `^[a-z0-9][a-z0-9-]{0,63}$`;
  mcode rejects anything else and `install-mcode.sh` skips mismatched skills. Put a
  human-readable label in `title:` instead.
- **Frontmatter** — `name` + `description` are required. `description` should
  list explicit trigger phrases so Claude knows when to invoke the skill
  automatically. Keep it **≤ 1024 characters** — mcode truncates the tail beyond
  that in its skill catalog, which silently drops trailing trigger words.
  The frontmatter must be **strictly valid YAML**: a bare `description:` value
  containing `": "` breaks mcode's parser and the skill loses its description
  entirely, so use a `>-` block scalar for anything with colons.
- **Independence** — each skill must work on its own. No skill depends on
  another skill's files being present.
- **Self-documentation** — the `SKILL.md` body should be enough for Claude to
  do the work; reference docs support but do not replace it.
- **Examples** — when a skill consumes a specific input format (rules,
  queries, configs), ship a small example in `examples/` so the workflow is
  obvious.

---

## License

Personal use. Add a license file before publishing externally.