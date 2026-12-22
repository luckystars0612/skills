# Collection reference

## Installing opengrab

Linux x86-64, static binary with published checksum:

```bash
D=$(mktemp -d) && cd "$D"
gh release download -R luckystars0612/opengrab -p '*.tar.gz*'   # or download from the releases page
sha256sum -c opengrab-*.tar.gz.sha256 && tar -xzf opengrab-*.tar.gz
install -Dm755 opengrab-*/opengrab ~/.local/bin/opengrab
```

Elsewhere, or if no release fits: `cargo install --git https://github.com/luckystars0612/opengrab`
(Rust 1.89+). Tell the user what you installed.

If neither works and the host may vanish, fall back to `wget` and say in the report that
hashes were computed after download, not on receipt:

```bash
wget -r -np -nH -e robots=off --restrict-file-names=nocontrol -N -T 30 -t 3 \
     -P "$CASE/raw" -o "$CASE/run.log" 'http://203.0.113.10:8000/'
cd "$CASE" && find raw -type f -print0 | xargs -0 sha256sum > SHA256SUMS
```

The triage script also accepts such a folder (no journal, so no coverage data).

## Useful combinations

| Situation | Options |
|---|---|
| Overview only | `--enum-only`; repeat without it to download |
| One file or subtree | `-f PATH`, `-d PATH/` (repeatable) |
| Weak or rate-limiting host (429, 503, resets) | `-t 2` to `-t 4`, `--timeout 60` |
| Host goes up and down | `--max-down 720` (minutes) |
| Huge irrelevant subtree | `-x path/part/` (substring match, so be specific) |
| Tor or SOCKS exit | `--proxy socks5://127.0.0.1:9050` |
| Stops at once with "disk space left" | The default keeps 5 GB free: ask the user for another folder, or to agree to a lower `--min-free` |
| Small disk | lower `-m` |

`-x` and `-m` can be changed between runs; the tree is not listed again.
Record every exclusion in the report.

## Reading `_meta/`

- `journal.jsonl`: one JSON object per line, `ev` is `run`, `list`, `file`, `skip` or
  `fail`. `file` has `key` (percent-encoded URL path), `path` (name below `raw/`),
  `sha256`, `size`, `ts` (receipt, UTC), `last_modified`, `server`.
- `listings/*.html`: original listing pages, evidence of what was offered.
- `skipped.tsv`, `failed.tsv`: written at the end of a run, describing that run.

Local names can differ from the original when a name is unsafe. Cite `key` for the
original and `path` for the local copy.

## Special cases

- **"is a web page, not a listing"**: an `index.html` hides that directory. Linked files
  are followed, others are invisible. Known names from elsewhere in the loot (scripts that
  reference `http://HOST/x.sh`) may be fetched with `-f`: that is a published URL, not
  guessing. Do not run a wordlist.
- **JavaScript or custom file managers** (h5ai, HFS, Caddy templates, S3 XML): if opengrab
  finds nothing, read the page source with one `curl`, collect the file links it exposes,
  and pass them with `-f`. For a bucket XML listing, use its `<Key>` values.
- **401, 403, login form**: out of bounds. Record it and stop there.
- **Exposed filesystem root** (`etc/ usr/ var/ home/`): `/proc`, `/sys` and `/dev` are
  skipped already. Prioritize with separate runs into the same folder:
  `-d root/ -d home/ -d opt/ -d tmp/ -d var/www/ -d var/log/ -d etc/`. Consider whether this
  is a compromised victim's machine and say so before pulling all of it.
- **Host already gone**: say so. Passive archives (Wayback, existing urlscan results) may
  hold a listing; searching them reveals your interest to that service, so ask first.
- **Changing content**: opengrab keeps finished files. Collect again into a second
  folder (location as in SKILL.md) and compare the two `_meta/SHA256SUMS` with `diff`.
