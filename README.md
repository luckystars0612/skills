# Custom Skills Collection

Agent skills for security research, reverse engineering and detection engineering,
installable into **Claude Code**, **Qwen Code** and **MiniMax Code (`mcode`)**. Each
top-level directory is one self-contained skill: instructions, reference docs, templates
and helper scripts. Clone the repo, run the installer for your host, and each skill
becomes available through the `Skill` tool or as `/<skill-name>`.

Read [CLAUDE.md](CLAUDE.md) for the scope and rules all of these assume.

## Install

A skill is any top-level directory containing a `SKILL.md`, so new ones are picked up
automatically. Every installer takes `--dry-run` (`-DryRun` in PowerShell) and overwrites
an existing copy of a skill. Start a new session afterward to load them.

| Host | Linux / macOS | Windows | Installs into |
|---|---|---|---|
| Claude Code | `./install.sh` | `.\install.ps1` | `~/.claude/skills/`, `~/.claude/commands/` |
| Qwen Code | `./install-qwen.sh` | `.\install-qwen.ps1` | `~/.qwen/skills/`, `~/.qwen/commands/` |
| MiniMax Code | `./install-mcode.sh` | `.\install-mcode.ps1` | `~/.minimax/skills/` |

Override the target with `CLAUDE_HOME`, `QWEN_HOME`, or `MINIMAX_HOME` /
`MINIMAX_DATA_DIR`. If PowerShell blocks a script:
`powershell -ExecutionPolicy Bypass -File .\install.ps1`.

Qwen Code uses the same layout and format as Claude Code but does not read `~/.claude`,
so run both installers if you use both hosts. `mcode` *does* auto-discover
`~/.claude/skills` and other foreign roots (`skills.external` in its `config.yaml`), so
installing natively only matters when that discovery is off or Claude Code is absent; it
has no user-level `commands/` directory, so a skill's `commands/*.md` is copied along but
only `/<skill-name>` is wired up. Its installer's header documents the discovery
precedence, and it skips any skill whose frontmatter `name` does not equal its directory
name, which `mcode` rejects.

### Context persistence hooks (optional, Claude Code)

`./install-hooks.sh` / `.\install-hooks.ps1` (both take `--uninstall` / `-Uninstall`)
register `hooks/inject_state.py`, which re-injects a project's `RESEARCH_STATE.md` and
memory files on session start and after compaction. Projects without a
`RESEARCH_STATE.md` are skipped.

## Skills

Slash commands listed here are installed to `commands/` by the Claude Code and Qwen Code
installers. Two skills are marked `disable-model-invocation`: they are never auto-invoked,
only started explicitly.

### Vulnerability research

| Skill | Purpose | Commands |
|---|---|---|
| [cve-hunt](cve-hunt/) | Find a **new** CVE at the boundary of an existing fix: variants, incomplete fixes, patch bypasses, proven live in Docker and packaged as an advisory. Explicit invoke only | `/cve-hunt`, `/cve-matrix`, `/cve-package` |
| [win-lpe-hunt](win-lpe-hunt/) | Windows LPE in SYSTEM services, AV/EDR agents, updaters and drivers: the confused-deputy file/registry class, as ranked falsifiable hypotheses. Per-vendor references (Defender, CrowdStrike, Kaspersky, Avast, NVIDIA, BitLocker) | `/win-lpe-hunt` |
| [bin-vuln-hunt](bin-vuln-hunt/) | New CVEs in Windows drivers, PE binaries and software bundles via REverie + IDA/WinDbg/x64dbg. Explicit invoke only | `/bin-vuln-hunt` |
| [vm-escape-hunt](vm-escape-hunt/) | Hypervisor guest-to-host escapes in VMM device emulation (`vmware-vmx`, VirtualBox, QEMU, Hyper-V): leak → heap groom → hijack chain | `/vm-escape-hunt` |
| [fw-iot-hunt](fw-iot-hunt/) | High/critical bugs in IoT/OT firmware (routers, NAS, cameras, gateways, PLCs): extraction, taint to privileged sinks, auth reachability, FirmAE emulation | `/fw-iot-hunt` |
| [runtime-core-vuln-hunt](runtime-core-vuln-hunt/) | Memory-safety bugs in language-runtime cores — PHP/Zend, Node/V8, CPython, Ruby MRI — deserialization, GC, bailout and native-binding surface, proven with ASAN | |
| [browser-bug-hunting](browser-bug-hunting/) | Browser and browser-app research (Chromium/Blink forks, Gecko, WebKit, Electron/CEF, mobile WebViews): recon, review lenses, harness, triage | |
| [analyze-firmware](analyze-firmware/) | Robot firmware: ROS/ROS2, RTOS, motor controllers, DDS/MQTT/CAN/EtherCAT/Modbus, through to PoC and report | |
| [vuln-audit](vuln-audit/) | Binary security audit: buffer overflows, format strings, integer issues, memory safety | |
| [byovd-killer](byovd-killer/) | Reverse a signed driver into a BYOVD AV/EDR killer, or pick the next target: seven primitive classes, five load/auth gates | `/byovd-killer` |

### Reverse engineering

| Skill | Purpose |
|---|---|
| [generic-re](generic-re/) | General binary analysis: functionality, architecture, data structures |
| [driver-analysis](driver-analysis/) | Windows kernel driver: DriverEntry, dispatch table, IOCTL handlers |
| [deobfuscation](deobfuscation/) | String decryption, control-flow flattening, opaque predicates, MBA, anti-disassembly |
| [ctf](ctf/) | Capture-the-flag reverse engineering |

### Malware and threat intelligence

| Skill | Purpose |
|---|---|
| [malware-analysis](malware-analysis/) | Windows PE malware: kill chain, IOC extraction, MITRE ATT&CK mapping |
| [linux-malware](linux-malware/) | ELF malware: packing, toolchain ID, persistence, C2, rootkits, miners, Go/Rust/Mirai |
| [opendir-hunt](opendir-hunt/) | Collect an exposed open directory with [opengrab](https://github.com/luckystars0612/opengrab) (resumable, SHA-256 per file), triage it offline with `scripts/opendir_triage.py`, and write a sourced investigation report. Only openly served content; never runs a sample or uses a found credential |

### Tooling and automation

| Skill | Purpose |
|---|---|
| [ida-scripting](ida-scripting/) | Write and run IDAPython scripts (full API reference) |
| [binja-scripting](binja-scripting/) | Write and run Binary Ninja Python scripts (full API reference) |
| [smart-patch-ida](smart-patch-ida/) | Patch binary code in IDA Pro from natural language |
| [smart-patch-binja](smart-patch-binja/) | Patch binary code in Binary Ninja from natural language |
| [modify](modify/) | Modify binary behavior from a description: explore, plan, patch, save |
| [llm-key-balance](llm-key-balance/) | Check remaining balance of an LLM API key: DeepSeek, OpenRouter, Moonshot/Kimi, SiliconFlow, New API/One API relay gateways |

### Detection engineering

| Skill | Purpose |
|---|---|
| [picus-threat-yaml](picus-threat-yaml/) | Author, validate and package custom threat YAML for the Picus SCV Threat Library, including SPL/Sigma/plain-goal conversion |

## Layout

```
<skill-name>/
├── SKILL.md       # required: frontmatter + instructions
├── commands/      # optional: slash commands (README.md is not installed)
├── references/    # optional: detailed reference docs
├── scripts/       # optional: helper scripts
├── templates/     # optional: output skeletons
└── examples/      # optional: sample inputs
```

## Adding a skill

1. Create a kebab-case directory at the repo root.
2. Write `SKILL.md` with frontmatter:
   ```yaml
   ---
   name: my-new-skill
   title: "My New Skill"
   description: >-
     What it does and the concrete phrases that should trigger it.
   ---
   ```
3. Add a row to the right table above.
4. Re-run the installers you use.

Conventions:

- **`name` must equal the directory name** and match `^[a-z0-9][a-z0-9-]{0,63}$`. Put the
  human-readable label in `title`.
- **Keep `description` under 1024 characters** and list explicit trigger phrases: it drives
  auto-invocation, and `mcode` truncates the tail beyond that. Use a `>-` block scalar, as
  a bare value containing `": "` breaks `mcode`'s YAML parser and the description is lost.
- **Each skill stands alone.** No skill may depend on another skill's files.
- **`SKILL.md` must be enough on its own**; reference docs support it, never replace it.
- Ship a small sample in `examples/` for any skill that consumes a specific input format.

## License

Personal use. Add a license file before publishing externally.
