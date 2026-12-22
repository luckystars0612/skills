# Analysis reference

## What each artifact answers

| Artifact | Pull out | Watch out for |
|---|---|---|
| `.bash_history`, `.zsh_history`, `.python_history` | Order of actions, targets, tool flags, inline credentials, typos and language | No timestamps unless `#epoch` lines exist. Order is per session, not global |
| `.ssh/` | `authorized_keys` comments (`user@host`), `known_hosts` (other infrastructure), key fingerprints (`ssh-keygen -lf`) | Hashed `known_hosts` can be tested against known IPs only. Never connect |
| `.gitconfig`, `.git/` | Name, email, remotes, commit times with time zone | Do not run git inside `raw/`: hooks and config can execute. Use `git --git-dir` on a copy with `-c core.fsmonitor= -c core.hooksPath=/dev/null` |
| C2 files (Cobalt Strike, Sliver, Mythic, Havoc, Metasploit `.rc`) | Listener host and port, URIs, user agent, watermark, sleep, keys | A cracked watermark is shared by many actors |
| Telegram or Discord bot code | Bot ID (digits before `:`), chat ID, webhook ID | The token is a live credential: never call the API with it |
| Phishing kit | Brand, exfil address, author signature, antibot list, result logs | Kit author is not the operator |
| Loader scripts (`.sh`, `.ps1`, `.hta`, `.lnk`, `.vbs`) | Next-stage URLs, persistence, kill list of competitors, architectures | Decode by reading; do not pipe into a shell |
| Miner config | Pool, wallet, worker name | Wallets and pools link campaigns |
| Ransomware kit | Note text, extension, contact, victim ID, build config | Builders leaked publicly are used by unrelated actors |
| Scanner output (nmap, masscan, nuclei, sqlmap, ffuf) | Target ranges, time, what succeeded | Target is not victim. Success needs proof such as output or a dump |
| AI agent transcripts, prompts, `.claude/`, `.cursor/` | Operator's requests in their own words, targets, timestamps | Rule 3 applies most here |
| Stolen data | Organisation, record count, fields, newest date, access path | Count with `wc`, `cut`, `sqlite3 -readonly`. Do not paste rows |
| Web logs in the loot | Who downloaded payloads (possible victims), operator IP | Researchers and scanners also appear; so do you |

## Safe static commands

Pass the path as an argument from outside `raw/`. Filenames are hostile: quote them, put
`--` before them, and use `-print0` with `xargs -0`. For text, use `cat -v` or the file
reading tool so terminal codes stay inert.

```bash
file -- "$F"; sha256sum -- "$F"; exiftool -- "$F"
strings -a -n 6 -- "$F" | head -200; strings -a -el -- "$F" | head -200   # ASCII, UTF-16
7z l -- "$F"; objdump -p -- "$F" | head -80
grep -raIl --include='*.py' -e 'pattern' "$CASE/raw"
base64 -d < in.b64 > "$CASE/analysis/stage2.bin"      # decode to a file, never to a shell
sqlite3 -readonly "file:$COPY?immutable=1" .schema     # on a copy
```

For XOR, RC4, AES or gzip layers write a small decoder in `analysis/scripts/` and run it
with `python3 -I`. Never `eval`, `pickle.load`, `yaml.load`, or import the sample.
Document properties and macros: `oletools` if installed, otherwise unzip a copy.

## IOC quality

Before an indicator goes into the report, decide its role from context:

- **Attacker infrastructure**: named in a payload, config or deployment script.
- **Target or victim**: in scan input, dumps, logs. Listed separately, never blocklisted.
- **Third party**: public resolvers, CDNs, package registries, cloud APIs, sandbox checks
  such as `api.ipify.org`. Drop, or note as behaviour.
- **Sample data**: documentation ranges, `example.com`, wordlists, library source. Drop.

For hashes report malware and unique tooling, not stock public software.

## Timeline

- `last_modified` is when the operator's server says the file changed. `git clone` and
  downloads reset it; `tar` and `rsync -a` preserve the older original time.
- Many files in the same second is one unpack event, not activity.
- An hour-of-day histogram suggests a time zone only with many independent events over
  several days. Always INFERRED.
- Prefer times inside content: logs, commits, `#epoch` history, PE compile time (forgeable).

## Attribution

Levels: **high** needs independent identifiers that agree (for example an SSH key comment,
a commit email and a panel login); **medium** one strong unique identifier or several weak
ones; **low** language, working hours, tool choice. Tool overlap alone is never attribution.
Consider false flags, resold kits, shared hosting and compromised hosts. Report the
identifier and let the investigator link it to a person through legal process.

## Reporting out

Abuse contact for the IP comes from `whois IP` (this tells only the registry). Notifying a
hoster can destroy evidence or alert the operator, so recommend it and let the user decide
timing, ideally after law enforcement has had the chance to request preservation.
