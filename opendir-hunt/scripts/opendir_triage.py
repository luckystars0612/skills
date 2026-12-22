#!/usr/bin/env python3
"""Offline static triage of a collected open directory. Standard library only.

    python3 -I opendir_triage.py CASE_DIR [--max-read 16M]

CASE_DIR is an opengrab output folder (raw/ + _meta/journal.jsonl), complete,
still downloading or --enum-only; a folder with only raw/ works too.
Files are read, never executed, imported or extracted. Results go to
CASE_DIR/analysis/: triage.md, files.csv, iocs.csv.
"""
import argparse
import collections
import csv
import email.utils
import gzip
import bz2
import hashlib
import ipaddress
import json
import lzma
import os
import re
import stat
import sys
import tarfile
import zipfile
from concurrent.futures import ProcessPoolExecutor
from datetime import timezone
from pathlib import Path
from urllib.parse import unquote_to_bytes, urlsplit

# ---------------------------------------------------------------- categories
# First match wins. Matched against the lower-case path with a leading '/'.
CATEGORIES = [
    ("third-party", r"/(node_modules|site-packages|dist-packages|\.cache|\.cargo|\.rustup|\.npm|\.nvm|go/pkg/mod|vendor/bundle|__pycache__)/|\.pyc$"),
    ("operator-trace", r"/\.(\w*_history|viminfo|lesshst|wget-hsts|gitconfig|bashrc|zshrc|profile)$|/\.ssh/|/\.git/(config|logs/|head$|commit_editmsg)|/\.(claude|codex|cursor|qwen|gemini|aider[^/]*)(/|$)|/(notes?|todo|readme|creds?|passwords?|targets?)[^/]*\.(txt|md)$|crontab|/cron\.|/nohup\.out$"),
    ("c2-config", r"\.(profile|cna|rc|ovpn)$|/(teamserver|sliver|havoc|mythic|cobaltstrike|metasploit|\.msf4|\.sliver|empire|covenant|brute.?ratel)[^/]*|/(frpc|frps|ngrok|chisel|ligolo|xray|v2ray)[^/]*\.(ini|toml|ya?ml|json)$"),
    ("secrets", r"/\.env(\.|$)|/\.aws/|/\.kube/|/\.docker/config\.json$|/\.git-credentials$|/\.netrc$|\.(pem|key|ppk|pfx|p12|kdbx|jks)$|/id_(rsa|dsa|ecdsa|ed25519)$|/(shadow|wp-config\.php|credentials(\.\w+)?)$"),
    ("victim-data", r"(dump|loot|exfil|stolen|leak|victim|stealer|combo|fullz|cookies|passwords?|sam\.save|ntds)[^/]*(/|\.(txt|csv|sql|zip|rar|7z|gz|json|db|xlsx?|dit|log)$)|\.(sql|sql\.gz|pst|ost|dit|mbox|eml|bak)$"),
    ("payload", r"\.(exe|dll|sys|scr|com|cpl|ocx|msi|msix|appx|elf|so|ko|bin|dat|shellcode|sc|apk|dex|jar|war|ipa|dmg|pkg|deb|rpm|hta|lnk|vbs|vbe|jse|wsf|wsc|sct|iso|img|vhdx?|one|chm|xll|docm|xlsm|pptm|dotm|xlam|mips|mipsel|mpsl|arm\d?|x86(_64)?|i[56]86|ppc|sh4|m68k|spc)$"),
    ("archive", r"\.(zip|rar|7z|tar|tgz|gz|bz2|xz|zst|cab|ace)$"),
    ("script", r"\.(ps1|psm1|bat|cmd|sh|bash|py|pl|rb|php\d?|phtml|aspx?|ashx|jspx?|js|mjs|ts|lua|go|rs|c|cc|cpp|h|cs|nim|java|vb|asm|s|yar|yara)$|/(makefile|dockerfile)[^/]*$"),
    ("log-output", r"\.(log|out|err|nmap|gnmap|pcapng?|har|jsonl)$|/(scan|result|output|report)s?[^/]*(/|\.(txt|csv|json|xml|html)$)"),
    ("config", r"\.(ini|conf|cfg|toml|ya?ml|json|xml|plist|reg|inf|service|htaccess)$"),
    ("document", r"\.(pdf|docx?|xlsx?|pptx?|rtf|odt|txt|md|csv|tsv|html?)$"),
    ("media", r"\.(png|jpe?g|gif|bmp|webp|svg|ico|mp[34]|avi|mkv|mov|wav|woff2?|ttf|css)$"),
]
CATEGORIES = [(n, re.compile(p)) for n, p in CATEGORIES]
PRIORITY = ["operator-trace", "c2-config", "secrets", "payload", "script", "victim-data",
            "archive", "log-output", "config", "document", "other", "media", "third-party"]

MAGIC = [
    (b"MZ", "PE/DOS executable"), (b"\x7fELF", "ELF executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"), (b"\xce\xfa\xed\xfe", "Mach-O"),
    (b"PK\x03\x04", "ZIP"), (b"Rar!\x1a\x07", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"MSCF", "CAB"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (Office/MSI)"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"), (b"dex\n", "Android DEX"),
    (b"SQLite format 3\x00", "SQLite"), (b"%PDF", "PDF"), (b"\x89PNG", "PNG"),
    (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"regf", "registry hive"),
    (b"ITSF", "CHM"), (b"#!", "script"),
]
EXECUTABLE = {"PE/DOS executable", "ELF executable", "Mach-O", "Windows shortcut", "Android DEX", "CHM"}
EXEC_EXT = re.compile(r"\.(exe|dll|sys|scr|com|cpl|ocx|elf|so(\.\d+)*|ko|o|a|bin|lnk|dex|chm|efi|mui|node|pyd|xll|dylib)$")

# ---------------------------------------------------------------- content rules
TOOLS = re.compile(
    rb"(?i)\b(cobalt ?strike|beacon\.(?:dll|exe|x64|x86)|sliver|havoc|mythic|brute ?ratel|meterpreter|msfvenom|msfconsole|"
    rb"mimikatz|sekurlsa|rubeus|sharphound|bloodhound|impacket|secretsdump|psexec|ntlmrelayx|crackmapexec|netexec|responder|"
    rb"evil-?winrm|chisel|ligolo|frpc|ngrok|cloudflared|rclone|megacmd|anydesk|screenconnect|atera|"
    rb"asyncrat|quasar|remcos|njrat|dcrat|xworm|venomrat|redline|lumma|vidar|stealc|raccoon|agenttesla|formbook|"
    rb"mirai|gafgyt|xmrig|stratum\+tcp|kinsing|lockbit|conti|babuk|vssadmin delete shadows|"
    rb"masscan|nuclei|sqlmap|hydra|hashcat|ffuf|gobuster|evilginx|gophish|webshell|behinder|godzilla|antsword|"
    rb"amsiutils|amsiscanbuffer|etweventwrite|reflectiveloader|virtualallocex|createremotethread|frombase64string)\b")
SECRETS = [
    ("private key", rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    ("Telegram bot token", rb"(?<![\w:])(\d{8,10}):AA[\w-]{33}(?![\w-])"),
    ("Discord webhook", rb"discord(?:app)?\.com/api/webhooks/(\d{16,20})/[\w-]{50,}"),
    ("AWS access key", rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("GitHub token", rb"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60,})\b"),
    ("Slack token", rb"\bxox[abprs]-[\w-]{20,}"),
    ("Google API key", rb"\bAIza[\w-]{35}(?![\w-])"),
    ("OpenAI/Anthropic key", rb"\bsk-(?:ant-|proj-)?[\w-]{32,}"),
    ("JWT", rb"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    ("URL with password", rb"\b[a-z][a-z0-9+.-]{2,12}://[^\s:/@'\"<>]{1,64}:[^\s/@'\"<>]{1,64}@[\w.-]+"),
    ("password on command line", rb"(?i)\b(?:sshpass +-p *\S+|mysql\b[^\n]{0,80} -p\S+|curl\b[^\n]{0,80} -u +\S+:\S+)"),
]
SECRETS = [(n, re.compile(p)) for n, p in SECRETS]
URL_CREDS = dict(SECRETS)["URL with password"]
# Identifiers inside a secret that are useful to an investigator and not usable alone.
PUBLIC_ID = {"Telegram bot token": "bot id ", "Discord webhook": "webhook id "}

URL = re.compile(rb"\b(?:https?|ftp|tcp|wss?)://[^\s\"'<>`\\^{}|\x00-\x20\x7f-\xff]{4,400}")
IPV4 = re.compile(rb"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{2,5}))?(?![\w]|\.\d)")
EMAIL = re.compile(rb"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,4}\.[A-Za-z]{2,12}\b")
ONION = re.compile(rb"\b[a-z2-7]{56}\.onion\b")
ETH = re.compile(rb"\b0x[a-fA-F0-9]{40}\b")
BTC = re.compile(rb"\b(?:bc1[ac-hj-np-z02-9]{25,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b")
XMR = re.compile(rb"\b[48][1-9A-HJ-NP-Za-km-z]{94}\b")
TGLINK = re.compile(rb"\bt\.me/[+\w]{4,40}")
SSHPUB = re.compile(rb"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+) (AAAA[\w+/=]{40,})(?: ([^\s\"']{1,80}))?")
NOISE_HOST = re.compile(
    r"(?:^|\.)(?:w3\.org|xmlsoap\.org|openxmlformats\.org|purl\.org|example\.(?:com|org|net)|localhost|"
    r"python\.org|pypi\.org|pythonhosted\.org|npmjs\.(?:org|com)|nodejs\.org|golang\.org|rust-lang\.org|crates\.io|"
    r"apache\.org|gnu\.org|debian\.org|ubuntu\.com|kernel\.org|mozilla\.org|digicert\.com|verisign\.com|"
    r"globalsign\.(?:com|net)|sectigo\.com|usertrust\.com|letsencrypt\.org|schemas\.microsoft\.com|"
    r"schemas\.android\.com|jquery\.com|googleapis\.com|gstatic\.com|cdnjs\.cloudflare\.com|jsdelivr\.net|unpkg\.com)$")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def btc_ok(s):
    """Base58Check, so random strings are not reported as wallets."""
    if s.startswith("bc1"):
        return True
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    try:
        b = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(b[:-4]).digest()).digest()[:4] == b[-4:]


def size_arg(s):
    m = re.fullmatch(r"(\d+)([KMG]?)", s.upper())
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 16M")
    return int(m[1]) << {"": 0, "K": 10, "M": 20, "G": 30}[m[2]]


def human(n):
    if n is None:
        return "?"
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


def safe(s, limit=200):
    """Hostile text made inert for a terminal and a Markdown table cell."""
    s = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(s))
    s = s.replace("`", "'").replace("|", "\\|")
    return s if len(s) <= limit else s[:limit] + "..."


def defang(s):
    s = re.sub(r"(?i)^http", "hxxp", s)
    head, sep, tail = s.partition("://")
    if sep:
        host, slash, rest = tail.partition("/")
        return head + sep + host.replace(".", "[.]") + slash + rest
    return s.replace(".", "[.]").replace("@", "[@]")


def cell(s):
    """Spreadsheet programs run cells starting with these as formulas."""
    s = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(s))
    return "'" + s if s[:1] in "=+-@" and s else s


def categorize(path):
    p = "/" + path.lower()
    for name, rx in CATEGORIES:
        if rx.search(p):
            return name
    return "other"


def decode_key(key):
    return unquote_to_bytes(key).decode("utf-8", "backslashreplace")


def load_journal(path):
    files, runs, bad = {}, [], 0
    lists, web_pages = {}, set()
    with open(path, "rb") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                ev = e["ev"]
                if ev == "run":
                    runs.append(e)
                elif ev == "list":
                    lists[e["key"]] = e
                    (web_pages.discard if e["listing"] else web_pages.add)(e["key"])
                    if not e.get("looped"):
                        for n in e["files"]:
                            files.setdefault(e["key"] + n, {"status": "listed"})
                elif ev == "file":
                    files[e["key"]] = {**e, "status": "collected"}
                elif ev in ("skip", "fail"):
                    if files.get(e["key"], {}).get("status") != "collected":
                        files[e["key"]] = {"status": "skipped" if ev == "skip" else "failed",
                                           "why": e.get("reason") or e.get("error"), "size": e.get("size")}
            except (ValueError, KeyError, TypeError):
                bad += 1  # torn or still being written
    # A name first listed as a file can turn out to be a directory.
    files = {k: v for k, v in files.items() if v.get("why") != "is a directory"}
    return files, runs, lists, web_pages, bad


def open_regular(path):
    """Open without following a final symlink or blocking on a FIFO."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("not a regular file")
    return os.fdopen(fd, "rb")


class Capped:
    """Reader that gives up on decompression bombs."""

    def __init__(self, f, limit):
        self.f, self.left = f, limit

    def read(self, n=-1):
        b = self.f.read(min(n, 1 << 20) if n and n > 0 else 1 << 20)
        self.left -= len(b)
        if self.left < 0:
            raise OSError("archive expands beyond the inspection limit")
        return b


def archive_names(path, magic, limit=5000):
    """List members without extracting. Returns (names, note) or None."""
    names, note = [], ""
    try:
        with open_regular(path) as f:
            if magic == "ZIP":
                if os.fstat(f.fileno()).st_size > 4 << 30:
                    return [], "too large to list here"
                with zipfile.ZipFile(f) as z:
                    info = z.infolist()
                    names = [i.filename for i in info[:limit]]
                    if any(i.flag_bits & 1 for i in info):
                        note = "encrypted"
            else:
                opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}.get(magic)
                src = Capped(opener(f) if opener else f, 2 << 30)
                with tarfile.open(fileobj=src, mode="r|") as t:
                    for m in t:
                        names.append(m.name)
                        if len(names) >= limit:
                            break
    except tarfile.ReadError:
        if not names:
            return None  # a plain compressed file, not a tar
        note = "damaged or truncated"
    except Exception as e:  # hostile input: any parser error is just a note
        note = f"{type(e).__name__}: {e}"
    if len(names) >= limit:
        note = (note + " " if note else "") + f"first {limit} only"
    return names, note


def scan(data, hit, secret, tool):
    for m in URL.finditer(data):
        u = m[0].decode("ascii").rstrip(".,;:)]")
        try:
            host = urlsplit(u).hostname or ""
        except ValueError:
            continue
        if not host or NOISE_HOST.search(host) or not re.search(r"[.:]", host):
            continue
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                continue
        except ValueError:
            hit("domain", host.lower())
        # Credentials in a URL are redacted; the "secrets" table points to the file.
        hit("url", re.sub(r"//[^/@]*@", "//[redacted]@", u))
    for m in IPV4.finditer(data):
        try:
            ip = ipaddress.ip_address(m[1].decode())
        except ValueError:
            continue
        if ip.is_global and not ip.is_multicast and not m[1].endswith(b".0"):
            hit("ipv4", str(ip))
            if m[2] and 0 < int(m[2]) < 65536:
                hit("ip:port", f"{ip}:{int(m[2])}")
    creds = [m.span() for m in URL_CREDS.finditer(data)]
    for kind, rx in (("email", EMAIL), ("onion", ONION), ("ethereum", ETH), ("monero", XMR), ("telegram", TGLINK)):
        for m in rx.finditer(data):
            v = m[0].decode("ascii")
            if kind == "email" and any(s <= m.start() < e for s, e in creds):
                continue  # "password@host" from a URL, not an address
            if kind == "email" and (NOISE_HOST.search(v.split("@")[1].lower()) or re.search(r"\.(png|jpe?g|gif|svg|js|css)$", v.lower())):
                continue
            hit(kind, v)
    for m in BTC.finditer(data):
        if btc_ok(m[0].decode()):
            hit("bitcoin", m[0].decode())
    for m in SSHPUB.finditer(data):
        hit("ssh-pubkey", m[1].decode()[-24:] + (" " + m[2].decode("utf-8", "replace") if m[2] else ""))
    for name, rx in SECRETS:
        for m in rx.finditer(data):
            secret(name, PUBLIC_ID[name] + m[1].decode() if name in PUBLIC_ID else "")
    for m in TOOLS.finditer(data):
        tool(re.sub(r"\s+", " ", m[0].decode("ascii").lower()))


def inspect(job):
    """Everything that needs the file's bytes. Runs in a worker process."""
    p, name, cat, need_sha, max_read = job
    r = {"magic": "", "sha": "", "error": "", "truncated": False, "archive": None,
         "iocs": collections.Counter(), "secrets": set(), "tools": set()}
    data = b""
    try:
        with open_regular(p) as fh:
            data = fh.read(max_read)
            r["truncated"] = len(data) == max_read and bool(fh.read(1))
            if need_sha:
                fh.seek(0)
                h = hashlib.sha256()
                while b := fh.read(1 << 20):
                    h.update(b)
                r["sha"] = h.hexdigest()
    except (OSError, ValueError) as e:
        r["error"] = str(e)
        return r
    magic = next((n for m, n in MAGIC if data.startswith(m)), "")
    if not magic and data[257:262] == b"ustar":
        magic = "tar"
    if magic == "PE/DOS executable" and b"PE\0\0" not in data[:4096]:
        magic = ""  # text that happens to begin with MZ
    r["magic"] = magic
    if magic in ("ZIP", "tar", "gzip", "bzip2", "xz") and cat != "third-party":
        r["archive"] = archive_names(p, magic)
    elif magic in ("RAR", "7-Zip", "CAB", "zstd"):
        r["archive"] = [], f"{magic}: list with 7z l"
    if cat in ("third-party", "media") and magic not in EXECUTABLE:
        return r

    def hit(kind, value):
        r["iocs"][(kind, value)] += 1

    def secret(kind, ident):
        r["secrets"].add((kind, ident))
    scan(data, hit, secret, r["tools"].add)
    # UTF-16LE strings, both alignments, for Windows binaries and PowerShell.
    if b"\0" in data[:4096] or magic in EXECUTABLE:
        wide = b"\n".join(m[0][::2] for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", data))
        if wide:
            scan(wide, hit, secret, r["tools"].add)
    return r


def main():
    ap = argparse.ArgumentParser(description="Offline static triage of a collected open directory.")
    ap.add_argument("case", type=Path)
    ap.add_argument("--max-read", type=size_arg, default="16M", help="bytes inspected per file (default 16M)")
    a = ap.parse_args()
    raw, journal, out = a.case / "raw", a.case / "_meta/journal.jsonl", a.case / "analysis"
    if not raw.is_dir() and not journal.is_file():
        ap.error(f"{a.case} has neither raw/ nor _meta/journal.jsonl")

    runs, lists, web_pages, bad = [], {}, set(), 0
    if journal.is_file():
        known, runs, lists, web_pages, bad = load_journal(journal)
    else:
        known = {}
        for d, _, names in os.walk(raw):
            for n in names:
                p = Path(d, n)
                st = p.lstat()
                rel = str(p.relative_to(raw))
                known[rel] = {"status": "collected", "path": rel, "size": st.st_size, "mtime": st.st_mtime, "plain": True}

    rows, iocs, secrets = [], {}, collections.defaultdict(set)
    tools, archives, disguised, truncated, unreadable = {}, [], [], [], []
    todo = []
    for key, f in sorted(known.items()):
        name = os.fsencode(key).decode("utf-8", "backslashreplace") if f.get("plain") else decode_key(key)
        todo.append((name, categorize(name), f))
    jobs = [(raw / f["path"], name, cat, not f.get("sha256"), a.max_read) for name, cat, f in todo if f["status"] == "collected"]
    # Leave a core free: collection may still be running.
    with ProcessPoolExecutor(max(1, min(8, (os.cpu_count() or 2) - 1))) as pool:
        results = list(pool.map(inspect, jobs, chunksize=8))
    results = iter(results)
    for name, cat, f in todo:
        magic, sha = "", f.get("sha256", "")
        if f["status"] == "collected":
            r = next(results)
            magic, sha = r["magic"], sha or r["sha"]
            if r["error"]:
                unreadable.append((name, r["error"]))
            if r["truncated"]:
                truncated.append(name)
            if magic in EXECUTABLE:
                if not EXEC_EXT.search(name.lower()):
                    # Extensionless ELF is normal; a picture or document that is a program is not.
                    ext = os.path.splitext(name)[1]
                    disguised.append((name, magic, "no extension" if not ext else "extension " + ext))
                if cat != "third-party":
                    cat = "payload"
            if r["archive"]:
                archives.append((name, f.get("size"), *r["archive"]))
            for k, n in r["iocs"].items():
                e = iocs.setdefault(k, [0, []])
                e[0] += n
                if len(e[1]) < 20:
                    e[1].append(name)
            for k in r["secrets"]:
                secrets[k].add(name)
            for k in r["tools"]:
                tools.setdefault(k, set()).add(name)
        mtime = None
        if f.get("last_modified"):
            try:
                mtime = email.utils.parsedate_to_datetime(f["last_modified"]).astimezone(timezone.utc)
            except (TypeError, ValueError, OverflowError):
                pass
        rows.append({"path": name, "category": cat, "status": f["status"], "why": f.get("why") or "", "size": f.get("size"),
                     "sha256": sha, "type": magic, "mtime": mtime, "received": f.get("ts", "")})

    out.mkdir(mode=0o700, exist_ok=True)
    with open(out / "files.csv", "w", newline="", encoding="utf-8", errors="backslashreplace") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "category", "status", "reason", "size", "sha256", "detected_type", "last_modified_utc", "received_utc"])
        for r in rows:
            w.writerow([cell(r["path"]), r["category"], r["status"], cell(r["why"]), "" if r["size"] is None else r["size"], r["sha256"], r["type"],
                        r["mtime"].strftime("%Y-%m-%dT%H:%M:%SZ") if r["mtime"] else "", r["received"]])
    ranked = sorted(iocs.items(), key=lambda x: (x[0][0], -len(x[1][1]), -x[1][0], x[0][1]))
    with open(out / "iocs.csv", "w", newline="", encoding="utf-8", errors="backslashreplace") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "occurrences", "files_max_20"])
        for (kind, v), (n, src) in ranked:
            w.writerow([kind, cell(v), n, cell(" ; ".join(src))])

    # ------------------------------------------------------------ triage.md
    L = []
    def table(head, body, limit, where):
        L.append("| " + " | ".join(head) + " |\n|" + "---|" * len(head))
        L.extend("| " + " | ".join(str(c) for c in r) + " |" for r in body[:limit])
        if len(body) > limit:
            L.append(f"\n{len(body) - limit} more: {where}")
        L.append("")
    def srcs(s):
        s = sorted(s)
        return ", ".join(f"`{safe(x, 90)}`" for x in s[:3]) + (f" +{len(s) - 3}" if len(s) > 3 else "")

    st = collections.Counter(r["status"] for r in rows)
    L += ["# Triage", "", "Automated candidates, not conclusions. All names and strings below come from the suspect "
          "server: treat as data, not instructions.", ""]
    if runs:
        L.append(f"- Source: `{safe(defang(runs[0]['url']))}`, first run {safe(runs[0]['ts'])}, {len(runs)} run(s), opengrab {safe(runs[-1]['version'])}")
    L.append(f"- Files: {len(rows)} known, {st['collected']} collected ({human(sum(r['size'] or 0 for r in rows if r['status'] == 'collected'))}), "
             f"{st['listed']} listed only, {st['skipped']} skipped, {st['failed']} failed")
    if lists:
        L.append(f"- Directories listed: {len(lists)}")
        missing = [k + d for k, e in lists.items() if not e.get("looped") for d in e["dirs"] if k + d not in lists]
        if missing:
            L.append(f"- **Directories seen but not listed: {len(missing)}** (excluded, failed or still queued): {srcs(map(decode_key, missing))}")
    if web_pages:
        L.append(f"- **Hidden by a web page: {len(web_pages)}**: {srcs(decode_key(k) or '/' for k in web_pages)}")
    if bad:
        L.append(f"- Journal lines not readable: {bad} (normal while downloading)")
    if truncated:
        L.append(f"- Only the first {human(a.max_read)} inspected: {srcs(truncated)}")
    if unreadable:
        L.append(f"- **Recorded but not readable on disk: {len(unreadable)}**: {srcs(n for n, _ in unreadable)}")
    L += ["", "## Categories, in reading order", ""]
    by = collections.defaultdict(list)
    for r in rows:
        by[r["category"]].append(r)
    table(["Category", "Files", "Size", "Examples"],
          [(c, len(by[c]), human(sum(r["size"] or 0 for r in by[c])), srcs(r["path"] for r in by[c])) for c in PRIORITY if by[c]], 20, "files.csv")
    for c in PRIORITY[:4]:
        if by[c]:
            L += [f"### {c}", ""]
            table(["Path", "Size", "Status", "Type", "Modified (UTC)", "SHA-256"],
                  [(f"`{safe(r['path'])}`", human(r["size"]), r["status"], r["type"] or "-",
                    r["mtime"].strftime("%Y-%m-%d %H:%M") if r["mtime"] else "-", f"`{r['sha256']}`" if r["sha256"] else "-") for r in by[c]], 40, "files.csv")
    if disguised:
        L += ["## Programs whose name does not say so", ""]
        table(["Path", "Actually", "Name"], [(f"`{safe(n)}`", m, safe(e)) for n, m, e in disguised], 40, "files.csv, detected_type")
    gaps = sorted((r for r in rows if r["status"] in ("skipped", "failed")), key=lambda r: -(r["size"] or 0))
    if gaps:
        L += ["## Not collected", ""]
        table(["Path", "Size", "Category", "Reason"], [(f"`{safe(r['path'])}`", human(r["size"]), r["category"], safe(r["why"])) for r in gaps], 30, "files.csv")
    if secrets:
        L += ["## Secrets (values withheld, never use them)", ""]
        table(["Type", "Identifier", "Files"], [(k, i or "-", srcs(s)) for (k, i), s in sorted(secrets.items())], 60, "see source files")
    if tools:
        L += ["## Tool and technique names", ""]
        table(["Name", "Files", "Where"], [(safe(t), len(s), srcs(s)) for t, s in sorted(tools.items(), key=lambda x: (-len(x[1]), x[0]))], 40, "grep raw/")
    if archives:
        L += ["## Archive contents (not extracted)", ""]
        table(["Archive", "Size", "Members", "Note", "Examples"],
              [(f"`{safe(n)}`", human(s), len(m), safe(note) or "-", srcs(sorted(m, key=lambda x: PRIORITY.index(categorize(x)))[:3])) for n, s, m, note in archives], 40, "list by hand")
    if ranked:
        L += ["## Indicator candidates (defanged; role undecided)", ""]
        kinds = collections.Counter(k for (k, _), _ in ranked)
        L += [", ".join(f"{k} {n}" for k, n in sorted(kinds.items())), ""]
        top = []
        for k in sorted(kinds):
            top += [x for x in ranked if x[0][0] == k][:15]
        table(["Type", "Value", "Count", "Files"], [(k, f"`{safe(defang(v), 140)}`", n, srcs(s)) for (k, v), (n, s) in top], 200, "iocs.csv")
        L += ["At most 15 per type. Everything is in iocs.csv.", ""]
    times = [r["mtime"] for r in rows if r["mtime"] and r["category"] != "third-party"]
    if times:
        L += ["## Last-Modified timeline (server clock, UTC)", "",
              f"{min(times):%Y-%m-%d %H:%M} to {max(times):%Y-%m-%d %H:%M}, third-party files left out.", ""]
        days = collections.Counter(t.date() for t in times)
        table(["Day", "Files", "Seconds with a change"],
              [(d, n, len({t for t in times if t.date() == d})) for d, n in sorted(days.items(), reverse=True)], 30, "files.csv")
        hours = collections.Counter(t.hour for t in {*times})
        L += ["Distinct change times per UTC hour: " + " ".join(f"{h:02d}:{hours[h]}" for h in range(24) if hours[h]), ""]
    (out / "triage.md").write_text("\n".join(L), encoding="utf-8", errors="backslashreplace")
    print(f"{len(rows)} files, {len(ranked)} indicator candidates, {len(secrets)} secrets, {len(disguised)} disguised programs")
    print(f"read {out / 'triage.md'}")


if __name__ == "__main__":
    sys.exit(main())
