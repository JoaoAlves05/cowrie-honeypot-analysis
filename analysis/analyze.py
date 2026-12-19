#!/usr/bin/env python3
"""
cowrie-analyze - analyse Cowrie honeypot JSON logs.

Subcommands
-----------
  summary    Overview of everything (default when no subcommand is given)
  ip         Investigate a single source IP
  session    Rebuild one session as a timeline
  campaigns  Group sessions that ran the same command sequence
  iocs       Export indicators of compromise (IPs, URLs, hashes, proxy targets)
  report     Write a self-contained HTML report

Safety
------
This tool is read-only. It never executes, unpacks or opens captured files
as programs: for downloads it only reads the first 64 bytes to identify the
file type. All attacker-controlled text is HTML-escaped in reports.

Only the Python standard library is used (Python 3.11+).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from glob import glob
from typing import Iterable, Iterator

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "log_pattern": "/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*",
    "downloads_dir": "/home/cowrie/my-honeypot/var/lib/cowrie/downloads",
    "exclude_ips": [],
    "top": 10,
    "cache_file": "~/.cache/cowrie-analyze/enrich.json",
    "cache_ttl_days": 7,
}

CONFIG_LOCATIONS = ["./cowrie-analyze.toml", "~/.config/cowrie-analyze.toml"]


def load_config(path: str | None) -> dict:
    """Merge the defaults with the first TOML config file found."""
    config = dict(DEFAULT_CONFIG)
    candidates = [path] if path else CONFIG_LOCATIONS
    for candidate in candidates:
        full = os.path.expanduser(candidate)
        if not os.path.isfile(full):
            if path:  # an explicit --config that does not exist is an error
                raise SystemExit(f"error: config file not found: {path}")
            continue
        if tomllib is None:
            raise SystemExit("error: reading TOML config needs Python 3.11+")
        with open(full, "rb") as f:
            config.update(tomllib.load(f))
        break
    return config


# --------------------------------------------------------------------------
# Time helpers
# --------------------------------------------------------------------------

RELATIVE_TIME = re.compile(r"^(\d+)([hdw])$")


def parse_ts(value: str | None) -> datetime | None:
    """Parse a Cowrie timestamp such as 2026-12-18T02:43:38.402592Z."""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def parse_when(text: str) -> datetime:
    """argparse type for --since/--until: '24h', '7d', '2w', a date or a datetime (UTC)."""
    text = text.strip()
    match = RELATIVE_TIME.match(text.lower())
    if match:
        amount, unit = int(match[1]), match[2]
        delta = {"h": timedelta(hours=amount), "d": timedelta(days=amount),
                 "w": timedelta(weeks=amount)}[unit]
        return datetime.now(timezone.utc) - delta
    ts = parse_ts(text)
    if ts is None:
        raise argparse.ArgumentTypeError(
            f"invalid time '{text}' (use e.g. 24h, 7d, 2026-12-20 or 2026-12-20T15:00)")
    return ts


def fmt_ts(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


# --------------------------------------------------------------------------
# IP helpers
# --------------------------------------------------------------------------

@lru_cache(maxsize=65536)
def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def subnet_of(ip: str) -> str:
    """Group an address into its /24 (IPv4) or /48 (IPv6) network."""
    addr = _ip(ip)
    if addr is None:
        return ip
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def anonymize_ip(ip: str) -> str:
    """Hide the host part: 203.0.113.7 -> 203.0.113.x, IPv6 keeps its /48."""
    addr = _ip(ip)
    if addr is None:
        return ip
    if addr.version == 4:
        return ".".join(ip.split(".")[:3] + ["x"])
    network = ipaddress.ip_network(f"{ip}/48", strict=False)
    return f"{network.network_address}x/48"


def is_public(ip: str) -> bool:
    addr = _ip(ip)
    return bool(addr and addr.is_global)


# --------------------------------------------------------------------------
# Reading the logs (streaming)
# --------------------------------------------------------------------------

@dataclass
class Filters:
    since: datetime | None = None
    until: datetime | None = None
    protocol: str | None = None
    exclude: list = field(default_factory=list)  # list of ip_network

    def is_excluded(self, ip: str | None) -> bool:
        if not ip or not self.exclude:
            return False
        return _excluded(ip, tuple(self.exclude))

    def accept(self, event: dict) -> bool:
        if self.protocol and event.get("protocol") not in (None, self.protocol):
            return False
        if self.since or self.until:
            ts = parse_ts(event.get("timestamp"))
            if ts is None:
                return False
            if self.since and ts < self.since:
                return False
            if self.until and ts > self.until:
                return False
        return True


@lru_cache(maxsize=65536)
def _excluded(ip: str, networks: tuple) -> bool:
    addr = _ip(ip)
    return bool(addr) and any(addr in net for net in networks)


def parse_networks(values: Iterable[str]) -> list:
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError:
            raise SystemExit(f"error: invalid IP or network in exclude list: {value}")
    return networks


def _mtime(path: str) -> float:
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def log_files(pattern: str) -> list[str]:
    # Oldest first (rotated files before the current cowrie.json), so sessions
    # that span midnight are read in order.
    files = sorted(glob(os.path.expanduser(pattern)), key=lambda p: (_mtime(p), p))
    if not files:
        raise FileNotFoundError(
            f"no log files match '{pattern}'. Check the path and that your user can "
            f"read it (e.g. is it a member of the 'cowrie' group? run: id)")
    return files


def _open_log(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def iter_events(pattern: str, filters: Filters | None = None) -> Iterator[dict]:
    """Yield one event (dict) at a time from every matching log file.

    Streaming keeps memory low even with months of logs. Sessions whose source
    IP is excluded are dropped entirely, including events that carry a
    different src_ip (e.g. direct-tcpip requests).
    """
    filters = filters or Filters()
    excluded_sessions: set[str] = set()
    for path in log_files(pattern):
        try:
            handle = _open_log(path)
        except PermissionError:
            warn(f"cannot read {path} (permission denied), skipping")
            continue
        with handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue  # half-written or corrupted line
                if not isinstance(event, dict):
                    continue
                session = event.get("session")
                if filters.is_excluded(event.get("src_ip")):
                    excluded_sessions.add(session)
                    continue
                if session in excluded_sessions:
                    continue
                if filters.accept(event):
                    yield event


# --------------------------------------------------------------------------
# Command classification (MITRE ATT&CK)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Technique:
    phase: str
    attack_id: str
    name: str
    pattern: re.Pattern = field(compare=False, hash=False, repr=False)

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.attack_id.replace(".", "/") + "/"


def _t(phase: str, attack_id: str, name: str, regex: str) -> Technique:
    return Technique(phase, attack_id, name, re.compile(regex, re.IGNORECASE))


# Order matters only for display. A command can match several techniques.
TECHNIQUES = [
    _t("Discovery", "T1082", "System Information Discovery",
       r"\buname\b|/proc/(cpuinfo|version|meminfo|self/exe)|\blscpu\b|\bnproc\b|"
       r"hostnamectl|/etc/(os|lsb)-release|\bfree\b|\bdf\b"),
    _t("Discovery", "T1033", "System Owner/User Discovery", r"^(whoami|id|w|who|last)\b"),
    _t("Discovery", "T1087.001", "Account Discovery: Local Account", r"/etc/(passwd|shadow|group)\b"),
    _t("Discovery", "T1057", "Process Discovery", r"^(ps|top|pgrep|pidof)\b"),
    _t("Discovery", "T1016", "System Network Configuration Discovery",
       r"\b(ifconfig|netstat|route|arp)\b|\bip\s+(a|addr|r|route|link)\b|/proc/net/"),
    _t("Execution", "T1059.004", "Command and Scripting Interpreter: Unix Shell",
       r"^(enable|system|shell|sh|linuxshell|bash|/bin/(ba)?sh)$"),
    _t("Defense Evasion", "T1497.001", "Virtualization/Sandbox Evasion: System Checks",
       r"busybox|/proc/1/|systemd-detect-virt|\bdmesg\b"),
    _t("Command and Control", "T1105", "Ingress Tool Transfer",
       r"\b(wget|curl|tftp|ftpget|scp|nc|ncat)\b"),
    _t("Defense Evasion", "T1222.002", "File and Directory Permissions Modification",
       r"\bchmod\b|\bchattr\b"),
    _t("Persistence", "T1053.003", "Scheduled Task/Job: Cron", r"crontab|/etc/cron|/var/spool/cron"),
    _t("Persistence", "T1098.004", "Account Manipulation: SSH Authorized Keys", r"authorized_keys"),
    _t("Persistence", "T1098", "Account Manipulation",
       r"^(sudo\s+)?(passwd|chpasswd|useradd|adduser|usermod)\b"),
    _t("Defense Evasion", "T1070.003", "Indicator Removal: Clear Command History",
       r"history\s+-c|HISTFILE|\.bash_history"),
    _t("Defense Evasion", "T1070.004", "Indicator Removal: File Deletion", r"\brm\s+-[a-z]*f"),
    _t("Impact", "T1496", "Resource Hijacking",
       r"xmrig|minerd|cpuminer|stratum\+tcp|cryptonight|monero|nicehash"),
]

# Techniques inferred from event types rather than from command text
T_BRUTE = _t("Credential Access", "T1110.001", "Brute Force: Password Guessing", r"$^")
T_PROXY = _t("Command and Control", "T1090", "Proxy", r"$^")

COMMAND_SPLIT = re.compile(r"\s*(?:;|&&|\|\||\|)\s*")


def classify_command(command: str) -> set[Technique]:
    """Return the ATT&CK techniques a command line matches (split on ; && || |)."""
    found = set()
    for part in COMMAND_SPLIT.split(command):
        part = part.strip()
        if not part:
            continue
        for technique in TECHNIQUES:
            if technique.pattern.search(part):
                found.add(technique)
    return found


def normalize_command(command: str) -> str:
    return " ".join(command.split())


# --------------------------------------------------------------------------
# Captured files
# --------------------------------------------------------------------------

ELF_MACHINES = {2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
                40: "ARM", 42: "SuperH", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}


def identify_file(path: str) -> str:
    """Identify a captured file from its first 64 bytes. Never executes it."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "unreadable (permissions)"
    except OSError as exc:
        return f"unreadable ({exc.strerror})"
    if not head:
        return "empty"
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        bits = {1: "32-bit", 2: "64-bit"}.get(head[4], "?-bit")
        byteorder = "big" if head[5] == 2 else "little"
        machine = int.from_bytes(head[18:20], byteorder)
        arch = ELF_MACHINES.get(machine, f"machine {machine}")
        return f"ELF {bits} {arch} ({byteorder}-endian)"
    if head[:2] == b"#!":
        interpreter = head.split(b"\n")[0][2:].decode("utf-8", "replace").strip()
        return f"script ({interpreter[:40]})"
    if head[:2] == b"\x1f\x8b":
        return "gzip archive"
    if head[:4] == b"PK\x03\x04":
        return "zip archive"
    if head[:3] == b"BZh":
        return "bzip2 archive"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz archive"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary data"


def file_size(path: str) -> int | None:
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def human_size(size: int | None) -> str:
    if size is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------

@dataclass
class Session:
    id: str
    src_ip: str = ""
    protocol: str = ""
    start: datetime | None = None
    end: datetime | None = None
    login_attempts: int = 0
    login_success: bool = False
    commands: list = field(default_factory=list)  # list of (epoch seconds|None, command)
    techniques: set = field(default_factory=set)
    downloads: int = 0
    proxy: bool = False
    client: str = ""

    @property
    def duration(self) -> float | None:
        if self.start and self.end:
            return (self.end - self.start).total_seconds()
        return None

    def behaviour(self) -> str:
        """Rough bot-vs-human heuristic based on the time between commands."""
        if not self.login_success and not self.commands:
            return "scan / no login"
        if not self.commands:
            return "login only"
        stamps = [ts for ts, _ in self.commands if ts is not None]
        if len(stamps) < 2:
            return "single command"
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        median = statistics.median(gaps)
        if median < 1.0:
            return "automated"
        if median >= 3.0:
            return "likely human"
        return "uncertain"


@dataclass
class Download:
    sha256: str
    urls: set = field(default_factory=set)
    sessions: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    first: datetime | None = None
    last: datetime | None = None
    kind: str = "download"  # or "upload"
    filename: str = ""


class Stats:
    """Single streaming pass over the events that keeps only aggregates."""

    def __init__(self) -> None:
        self.total = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.by_type: Counter = Counter()
        self.protocols: Counter = Counter()
        self.ips: Counter = Counter()
        self.ip_first: dict[str, datetime] = {}
        self.ip_last: dict[str, datetime] = {}
        self.subnets: Counter = Counter()
        self.usernames: Counter = Counter()
        self.passwords: Counter = Counter()
        self.credentials: Counter = Counter()
        self.commands: Counter = Counter()
        self.failed_commands: Counter = Counter()
        self.downloads: dict[str, Download] = {}
        self.failed_downloads: Counter = Counter()
        self.failed_first: dict[str, datetime] = {}
        self.proxy_targets: Counter = Counter()
        self.clients: Counter = Counter()
        self.hassh: Counter = Counter()
        self.per_day: Counter = Counter()
        self.per_hour: Counter = Counter()
        self.sessions: dict[str, Session] = {}

    # -- building ----------------------------------------------------------
    def _session(self, event: dict) -> Session:
        sid = event.get("session") or "?"
        session = self.sessions.get(sid)
        if session is None:
            session = self.sessions[sid] = Session(sid)
        return session

    def add(self, event: dict) -> None:
        self.total += 1
        eventid = event.get("eventid", "?")
        self.by_type[eventid] += 1
        ts = parse_ts(event.get("timestamp"))
        if ts:
            self.first = ts if self.first is None or ts < self.first else self.first
            self.last = ts if self.last is None or ts > self.last else self.last
        session = self._session(event)
        if ts:
            session.start = ts if session.start is None or ts < session.start else session.start
            session.end = ts if session.end is None or ts > session.end else session.end

        if eventid == "cowrie.session.connect":
            ip = event.get("src_ip", "?")
            session.src_ip = ip
            session.protocol = event.get("protocol", "")
            self.protocols[session.protocol or "?"] += 1
            self.ips[ip] += 1
            self.subnets[subnet_of(ip)] += 1
            if ts:
                if ip not in self.ip_first or ts < self.ip_first[ip]:
                    self.ip_first[ip] = ts
                if ip not in self.ip_last or ts > self.ip_last[ip]:
                    self.ip_last[ip] = ts
                self.per_day[ts.strftime("%Y-%m-%d")] += 1
                self.per_hour[ts.hour] += 1
        elif not session.src_ip and event.get("src_ip"):
            session.src_ip = event["src_ip"]

        if eventid.startswith("cowrie.login."):
            session.login_attempts += 1
            username = event.get("username")
            password = event.get("password")
            if username is not None:
                self.usernames[str(username)] += 1
            if password is not None:
                self.passwords[str(password)] += 1
                self.credentials[f"{username}:{password}"] += 1
            if eventid == "cowrie.login.success":
                session.login_success = True
        elif eventid == "cowrie.command.input":
            # sys.intern: bots repeat the same commands thousands of times, so
            # sharing one copy of each string keeps memory low on a small VM.
            command = sys.intern(normalize_command(str(event.get("input", ""))))
            session.commands.append((ts.timestamp() if ts else None, command))
            if command:
                self.commands[command] += 1
                session.techniques |= classify_command(command)
        elif eventid == "cowrie.command.failed":
            self.failed_commands[normalize_command(str(event.get("input", "")))] += 1
        elif eventid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            sha = event.get("shasum")
            if sha:
                item = self.downloads.get(sha)
                if item is None:
                    item = self.downloads[sha] = Download(sha)
                    item.kind = "upload" if eventid.endswith("upload") else "download"
                if event.get("url"):
                    item.urls.add(event["url"])
                if event.get("filename"):
                    item.filename = event["filename"]
                item.sessions.add(session.id)
                if session.src_ip:
                    item.ips.add(session.src_ip)
                if ts:
                    item.first = ts if item.first is None or ts < item.first else item.first
                    item.last = ts if item.last is None or ts > item.last else item.last
                session.downloads += 1
        elif eventid == "cowrie.session.file_download.failed":
            url = event.get("url")
            if url:
                self.failed_downloads[url] += 1
                if ts and (url not in self.failed_first or ts < self.failed_first[url]):
                    self.failed_first[url] = ts
        elif eventid == "cowrie.direct-tcpip.request":
            # In this event dst_ip/dst_port are where the attacker wanted to go.
            target = f"{event.get('dst_ip', '?')}:{event.get('dst_port', '?')}"
            self.proxy_targets[target] += 1
            session.proxy = True
        elif eventid == "cowrie.client.version":
            version = str(event.get("version", "?"))
            self.clients[version] += 1
            session.client = version
        elif eventid == "cowrie.client.kex":
            if event.get("hassh"):
                self.hassh[event["hassh"]] += 1

    # -- derived results ---------------------------------------------------
    def techniques(self) -> Counter:
        """Number of sessions that used each technique."""
        counter: Counter = Counter()
        for session in self.sessions.values():
            for technique in session.techniques:
                counter[technique] += 1
            if session.login_attempts:
                counter[T_BRUTE] += 1
            if session.proxy:
                counter[T_PROXY] += 1
        return counter

    def behaviours(self) -> Counter:
        return Counter(s.behaviour() for s in self.sessions.values() if s.src_ip)

    def campaigns(self, min_sessions: int = 3) -> list[dict]:
        """Group sessions by identical command sequences."""
        groups: dict[tuple, list[Session]] = defaultdict(list)
        for session in self.sessions.values():
            sequence = tuple(cmd for _, cmd in session.commands if cmd)
            if sequence:
                groups[sequence].append(session)
        result = []
        for sequence, sessions in groups.items():
            if len(sessions) < min_sessions:
                continue
            starts = [s.start for s in sessions if s.start]
            result.append({
                "id": hashlib.sha1("\n".join(sequence).encode()).hexdigest()[:10],
                "sessions": len(sessions),
                "ips": len({s.src_ip for s in sessions}),
                "subnets": len({subnet_of(s.src_ip) for s in sessions}),
                "protocols": sorted({s.protocol for s in sessions if s.protocol}),
                "first": min(starts) if starts else None,
                "last": max(starts) if starts else None,
                "commands": list(sequence),
                "techniques": sorted({t.attack_id for s in sessions for t in s.techniques}),
            })
        result.sort(key=lambda c: (-c["sessions"], -c["ips"]))
        return result

    @property
    def login_attempts(self) -> int:
        return self.by_type["cowrie.login.success"] + self.by_type["cowrie.login.failed"]


def build_stats(pattern: str, filters: Filters) -> Stats:
    stats = Stats()
    for event in iter_events(pattern, filters):
        stats.add(event)
    return stats


# --------------------------------------------------------------------------
# Optional enrichment (needs internet; results are cached)
# --------------------------------------------------------------------------

def http_json(url: str, headers: dict | None = None, data: bytes | None = None,
              timeout: int = 20):
    request = urllib.request.Request(url, data=data, headers={
        "User-Agent": f"cowrie-analyze/{__version__}", **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


class Enricher:
    """GeoIP/ASN (ip-api.com), AbuseIPDB and VirusTotal lookups with a JSON cache.

    API keys come from environment variables, never from code or config:
      ABUSEIPDB_API_KEY, VT_API_KEY
    """

    VT_DELAY = 15.5  # free VirusTotal API: 4 requests per minute

    def __init__(self, cache_file: str, ttl_days: int = 7) -> None:
        self.cache_file = os.path.expanduser(cache_file)
        self.ttl = ttl_days * 86400
        self.cache: dict = {"geo": {}, "abuse": {}, "vt": {}}
        self._last_vt = 0.0
        try:
            with open(self.cache_file, encoding="utf-8") as f:
                loaded = json.load(f)
            for key in self.cache:
                self.cache[key].update(loaded.get(key, {}))
        except (OSError, json.JSONDecodeError):
            pass
        self.abuse_key = os.environ.get("ABUSEIPDB_API_KEY")
        self.vt_key = os.environ.get("VT_API_KEY")

    def _cached(self, kind: str, key: str):
        item = self.cache[kind].get(key)
        if item and time.time() - item.get("_ts", 0) < self.ttl:
            return item
        return None

    def _store(self, kind: str, key: str, value: dict) -> dict:
        value = dict(value, _ts=time.time())
        self.cache[kind][key] = value
        return value

    def save(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.cache_file) or ".", exist_ok=True)
            tmp = self.cache_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.cache, f)
            os.replace(tmp, self.cache_file)
        except OSError as exc:
            warn(f"could not write enrichment cache: {exc}")

    def geo(self, ips: Iterable[str]) -> dict[str, dict]:
        """Country/ASN via the ip-api.com batch endpoint (free, plain HTTP, 100 IPs/request)."""
        result, missing = {}, []
        for ip in ips:
            if not is_public(ip):
                continue
            cached = self._cached("geo", ip)
            if cached:
                result[ip] = cached
            else:
                missing.append(ip)
        for start in range(0, len(missing), 100):
            chunk = missing[start:start + 100]
            body = json.dumps([{"query": ip, "fields": "status,countryCode,country,as,isp,query"}
                               for ip in chunk]).encode()
            try:
                answer = http_json("http://ip-api.com/batch", {"Content-Type": "application/json"},
                                   data=body)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                warn(f"GeoIP lookup failed: {exc}")
                break
            for item in answer:
                if item.get("status") == "success":
                    result[item["query"]] = self._store("geo", item["query"], {
                        "country": item.get("countryCode", ""), "country_name": item.get("country", ""),
                        "asn": item.get("as", ""), "isp": item.get("isp", "")})
        return result

    def abuse(self, ip: str) -> dict | None:
        if not self.abuse_key or not is_public(ip):
            return None
        cached = self._cached("abuse", ip)
        if cached:
            return cached
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        try:
            data = http_json(url, {"Key": self.abuse_key, "Accept": "application/json"})["data"]
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            warn(f"AbuseIPDB lookup failed for {ip}: {exc}")
            return None
        return self._store("abuse", ip, {"score": data.get("abuseConfidenceScore"),
                                         "reports": data.get("totalReports"),
                                         "usage": data.get("usageType") or ""})

    def virustotal(self, sha256: str) -> dict | None:
        if not self.vt_key:
            return None
        cached = self._cached("vt", sha256)
        if cached:
            return cached
        wait = self.VT_DELAY - (time.time() - self._last_vt)
        if wait > 0:
            time.sleep(wait)
        self._last_vt = time.time()
        try:
            data = http_json(f"https://www.virustotal.com/api/v3/files/{sha256}",
                             {"x-apikey": self.vt_key})["data"]["attributes"]
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return self._store("vt", sha256, {"found": False})
            warn(f"VirusTotal lookup failed for {sha256[:12]}: HTTP {exc.code}")
            return None
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            warn(f"VirusTotal lookup failed for {sha256[:12]}: {exc}")
            return None
        stats = data.get("last_analysis_stats", {})
        label = (data.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
        return self._store("vt", sha256, {
            "found": True, "malicious": stats.get("malicious", 0),
            "total": sum(v for v in stats.values() if isinstance(v, int)),
            "label": label, "type": data.get("type_description", "")})


def enrichment_note(enricher: Enricher) -> list[str]:
    notes = ["GeoIP/ASN: ip-api.com (free, plain HTTP)"]
    notes.append("AbuseIPDB: on" if enricher.abuse_key else "AbuseIPDB: off (set ABUSEIPDB_API_KEY)")
    notes.append("VirusTotal: on" if enricher.vt_key else "VirusTotal: off (set VT_API_KEY)")
    return notes


# --------------------------------------------------------------------------
# Terminal output
# --------------------------------------------------------------------------

def warn(message: str) -> None:
    print(f"warning: {message}", file=sys.stderr)


class Printer:
    def __init__(self, color: bool, anonymize: bool) -> None:
        self.color = color
        self.anonymize = anonymize

    def _c(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def ip(self, ip: str) -> str:
        return anonymize_ip(ip) if self.anonymize else ip

    def title(self, text: str) -> None:
        print()
        print(self._c(text, "1;36"))
        print(self._c("=" * len(text), "36"))

    def section(self, text: str) -> None:
        print()
        print(self._c(text, "1"))

    def kv(self, rows: list[tuple[str, object]]) -> None:
        width = max((len(k) for k, _ in rows), default=0)
        for key, value in rows:
            print(f"  {key.ljust(width)}  {value}")

    def table(self, headers: list[str], rows: list[list], right: set[int] | None = None,
              max_width: int = 70) -> None:
        if not rows:
            print("  (none)")
            return
        right = right or set()
        cells = [[_clip(str(c), max_width) for c in row] for row in rows]
        widths = [max(len(h), *(len(r[i]) for r in cells)) for i, h in enumerate(headers)]

        def fmt(row):
            return "  ".join(c.rjust(w) if i in right else c.ljust(w)
                             for i, (c, w) in enumerate(zip(row, widths))).rstrip()
        print("  " + self._c(fmt(headers), "2"))
        for row in cells:
            print("  " + fmt(row))

    def bars(self, items: list[tuple[str, int]], width: int = 40) -> None:
        if not items:
            print("  (none)")
            return
        peak = max(v for _, v in items) or 1
        label_w = max(len(str(k)) for k, _ in items)
        for label, value in items:
            bar = "#" * max(1, round(width * value / peak)) if value else ""
            print(f"  {str(label).ljust(label_w)}  {str(value).rjust(6)}  {self._c(bar, '34')}")


def _clip(text: str, width: int) -> str:
    text = text.replace("\n", "\\n").replace("\r", "\\r")
    return text if len(text) <= width else text[: width - 1] + "…"


# --------------------------------------------------------------------------
# summary
# --------------------------------------------------------------------------

SECTIONS = ["overview", "timeline", "protocols", "ips", "subnets", "credentials", "commands",
            "attack", "behaviour", "campaigns", "downloads", "proxy", "clients"]


def summary_data(stats: Stats, top: int, downloads_dir: str, anonymize: bool,
                 geo: dict | None = None, vt: dict | None = None,
                 abuse: dict | None = None) -> dict:
    """Everything the summary shows, as plain data (used by terminal, JSON and HTML)."""
    geo, vt, abuse = geo or {}, vt or {}, abuse or {}
    show = anonymize_ip if anonymize else (lambda ip: ip)

    def ip_row(ip, count):
        info = geo.get(ip, {})
        return {"ip": show(ip), "connections": count, "first_seen": fmt_ts(stats.ip_first.get(ip)),
                "last_seen": fmt_ts(stats.ip_last.get(ip)), "country": info.get("country", ""),
                "asn": info.get("asn", ""),
                "abuse_score": (abuse.get(ip) or {}).get("score")}

    downloads = []
    for item in sorted(stats.downloads.values(), key=lambda d: (-len(d.sessions), d.sha256)):
        path = os.path.join(downloads_dir, item.sha256)
        info = vt.get(item.sha256) or {}
        downloads.append({
            "sha256": item.sha256, "kind": item.kind, "type": identify_file(path),
            "size": file_size(path), "sessions": len(item.sessions), "ips": len(item.ips),
            "urls": sorted(item.urls), "filename": item.filename,
            "first_seen": fmt_ts(item.first), "last_seen": fmt_ts(item.last),
            "vt": info if info else None})

    techniques = stats.techniques()
    sessions_total = sum(1 for s in stats.sessions.values() if s.src_ip)
    return {
        "overview": {
            "events": stats.total, "sessions": sessions_total, "unique_ips": len(stats.ips),
            "unique_subnets": len(stats.subnets), "login_attempts": stats.login_attempts,
            "commands": sum(stats.commands.values()), "unique_commands": len(stats.commands),
            "captured_files": len(stats.downloads),
            "first_event": fmt_ts(stats.first), "last_event": fmt_ts(stats.last),
        },
        "event_types": stats.by_type.most_common(),
        "timeline": {"per_day": sorted(stats.per_day.items()),
                     "per_hour": [(h, stats.per_hour.get(h, 0)) for h in range(24)]},
        "protocols": stats.protocols.most_common(),
        "ips": [ip_row(ip, n) for ip, n in stats.ips.most_common(top)],
        "subnets": stats.subnets.most_common(top),
        "usernames": stats.usernames.most_common(top),
        "passwords": stats.passwords.most_common(top),
        "credentials": stats.credentials.most_common(top),
        "commands": stats.commands.most_common(top),
        "failed_commands": stats.failed_commands.most_common(top),
        "attack": [{"phase": t.phase, "id": t.attack_id, "name": t.name, "url": t.url,
                    "sessions": n} for t, n in techniques.most_common()],
        "behaviour": stats.behaviours().most_common(),
        "campaigns": stats.campaigns(),
        "downloads": downloads,
        "failed_downloads": stats.failed_downloads.most_common(top),
        "proxy": stats.proxy_targets.most_common(top),
        "clients": stats.clients.most_common(top),
        "hassh": stats.hassh.most_common(top),
    }


def print_summary(data: dict, p: Printer, sections: list[str], top: int) -> None:
    o = data["overview"]
    if "overview" in sections:
        p.title("Cowrie honeypot summary")
        p.kv([("Period", f"{o['first_event']}  ->  {o['last_event']} (UTC)"),
              ("Events", o["events"]), ("Sessions", o["sessions"]),
              ("Unique source IPs", f"{o['unique_ips']} in {o['unique_subnets']} subnets"),
              ("Login attempts", o["login_attempts"]),
              ("Commands", f"{o['commands']} ({o['unique_commands']} unique)"),
              ("Captured files", o["captured_files"])])
        p.section("Events by type")
        p.table(["count", "event"], [[n, t] for t, n in data["event_types"]], right={0})
    if "timeline" in sections:
        p.section("Connections per day")
        p.bars(data["timeline"]["per_day"])
        p.section("Connections by hour of day (UTC)")
        p.bars([(f"{h:02d}h", n) for h, n in data["timeline"]["per_hour"]])
    if "protocols" in sections:
        p.section("Connections by protocol")
        p.bars(data["protocols"])
    if "ips" in sections:
        p.section(f"Top {top} source IPs")
        enriched = any(r["country"] for r in data["ips"])
        headers = ["connections", "ip", "first seen", "last seen"]
        if enriched:
            headers += ["cc", "asn", "abuse"]
        rows = []
        for r in data["ips"]:
            row = [r["connections"], r["ip"], r["first_seen"], r["last_seen"]]
            if enriched:
                row += [r["country"], r["asn"], "" if r["abuse_score"] is None else f"{r['abuse_score']}%"]
            rows.append(row)
        p.table(headers, rows, right={0}, max_width=40)
    if "subnets" in sections:
        p.section(f"Top {top} source subnets")
        p.table(["connections", "subnet"], [[n, s] for s, n in data["subnets"]], right={0})
    if "credentials" in sections:
        p.section(f"Top {top} usernames")
        p.table(["attempts", "username"], [[n, u] for u, n in data["usernames"]], right={0})
        p.section(f"Top {top} passwords")
        p.table(["attempts", "password"], [[n, pw] for pw, n in data["passwords"]], right={0})
        p.section(f"Top {top} username:password pairs")
        p.table(["attempts", "credentials"], [[n, c] for c, n in data["credentials"]], right={0})
    if "commands" in sections:
        p.section(f"Top {top} commands")
        p.table(["count", "command"], [[n, c] for c, n in data["commands"]], right={0}, max_width=90)
        p.section(f"Top {top} commands not emulated by Cowrie")
        p.table(["count", "command"], [[n, c] for c, n in data["failed_commands"]], right={0},
                max_width=90)
    if "attack" in sections:
        p.section("MITRE ATT&CK techniques (sessions)")
        p.table(["sessions", "id", "phase", "technique"],
                [[t["sessions"], t["id"], t["phase"], t["name"]] for t in data["attack"]], right={0})
    if "behaviour" in sections:
        p.section("Session behaviour (heuristic: time between commands)")
        p.bars(data["behaviour"])
    if "campaigns" in sections:
        p.section("Campaigns (same command sequence in 3+ sessions)")
        rows = [[c["sessions"], c["ips"], c["id"], ",".join(c["protocols"]), fmt_ts(c["first"]),
                 _clip(" ; ".join(c["commands"]), 60)] for c in data["campaigns"][:top]]
        p.table(["sessions", "ips", "id", "proto", "first seen", "commands"], rows, right={0, 1})
        if data["campaigns"]:
            print("  Details: analyze.py campaigns")
    if "downloads" in sections:
        p.section("Captured files (never executed)")
        rows = []
        for d in data["downloads"][:top]:
            vt = d["vt"]
            vt_text = ""
            if vt:
                vt_text = (f"{vt['malicious']}/{vt['total']} {vt['label']}".strip()
                           if vt.get("found") else "not in VT")
            rows.append([d["sessions"], d["sha256"][:16], human_size(d["size"]), d["type"],
                         d["kind"], vt_text or (d["urls"][0] if d["urls"] else d["filename"])])
        p.table(["sessions", "sha256", "size", "type", "via", "vt / source"], rows, right={0, 2},
                max_width=60)
        if data["failed_downloads"]:
            p.section("Failed download URLs")
            p.table(["count", "url"], [[n, u] for u, n in data["failed_downloads"]], right={0})
    if "proxy" in sections:
        p.section("Proxy attempts (direct-tcpip destinations)")
        p.table(["count", "destination"], [[n, d] for d, n in data["proxy"]], right={0})
    if "clients" in sections:
        p.section("SSH client versions")
        p.table(["count", "client"], [[n, c] for c, n in data["clients"]], right={0})
        p.section("HASSH client fingerprints")
        p.table(["count", "hassh"], [[n, h] for h, n in data["hassh"]], right={0})


# --------------------------------------------------------------------------
# HTML report
# --------------------------------------------------------------------------

def esc(value) -> str:
    """Escape attacker-controlled text before it goes into HTML (prevents XSS)."""
    return html.escape(str(value), quote=True)


def svg_hbars(items: list[tuple[str, int]], label_width: int = 260, width: int = 760) -> str:
    """Horizontal bar chart as inline SVG (no JavaScript needed)."""
    if not items:
        return '<p class="muted">No data.</p>'
    bar_h, gap = 20, 6
    peak = max(v for _, v in items) or 1
    height = len(items) * (bar_h + gap) + gap
    out = [f'<svg viewBox="0 0 {width} {height}" class="chart" role="img">']
    for i, (label, value) in enumerate(items):
        y = gap + i * (bar_h + gap)
        w = max(2.0, (width - label_width - 70) * value / peak)
        max_chars = max(8, label_width // 7)
        out.append(f'<text x="{label_width - 8}" y="{y + bar_h * 0.72:.1f}" text-anchor="end">'
                   f'{esc(_clip(str(label), max_chars))}</text>')
        out.append(f'<rect x="{label_width}" y="{y}" width="{w:.1f}" height="{bar_h}" rx="3"/>')
        out.append(f'<text x="{label_width + w + 6:.1f}" y="{y + bar_h * 0.72:.1f}" class="val">'
                   f'{value}</text>')
    out.append("</svg>")
    return "".join(out)


def svg_columns(items: list[tuple[str, int]], width: int = 760, height: int = 200) -> str:
    """Vertical column chart as inline SVG (no JavaScript needed)."""
    if not items:
        return '<p class="muted">No data.</p>'
    pad_bottom, pad_top = 34, 16
    peak = max(v for _, v in items) or 1
    slot = (width - 20) / len(items)
    bar_w = max(2.0, min(slot * 0.7, 36.0))
    every = max(1, len(items) // 12)
    out = [f'<svg viewBox="0 0 {width} {height}" class="chart" role="img">']
    for i, (label, value) in enumerate(items):
        h = (height - pad_bottom - pad_top) * value / peak
        x = 10 + i * slot + (slot - bar_w) / 2
        y = height - pad_bottom - h
        out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{max(h, 0):.1f}" rx="2">'
                   f'<title>{esc(label)}: {value}</title></rect>')
        if i % every == 0:
            out.append(f'<text x="{x + bar_w / 2:.1f}" y="{height - 12}" text-anchor="middle" '
                       f'class="axis">{esc(label)}</text>')
    out.append("</svg>")
    return "".join(out)


def html_table(headers: list[str], rows: list[list], numeric: set[int] | None = None) -> str:
    if not rows:
        return '<p class="muted">None.</p>'
    numeric = numeric or set()
    head = "".join(f'<th class="{"num" if i in numeric else ""}">{esc(h)}</th>'
                   for i, h in enumerate(headers))
    body = []
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            if isinstance(cell, tuple) and cell[0] == "raw":  # already-escaped HTML
                content = cell[1]
            else:
                content = esc(cell)
            cells.append(f'<td class="{"num" if i in numeric else ""}">{content}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f'<table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table>'


REPORT_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--text:#1c2330;--muted:#6b7280;--line:#e5e7eb;--accent:#3b6fd8}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--text:#e6e9ef;
--muted:#9aa3b2;--line:#262c37;--accent:#6f9bff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1060px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:40px 0 12px}
.muted{color:var(--muted)}.sub{color:var(--muted);margin:0 0 24px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi b{display:block;font-size:24px}.kpi span{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;overflow-x:auto}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:16px}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}td.num,th.num{text-align:right;white-space:nowrap}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;word-break:break-all}
.chart{width:100%;height:auto}.chart rect{fill:var(--accent)}.chart text{fill:var(--text);font-size:12px}
.chart .val,.chart .axis{fill:var(--muted);font-size:11px}
a{color:var(--accent)}.note{font-size:13px;color:var(--muted);margin-top:8px}
footer{margin-top:48px;color:var(--muted);font-size:13px}
"""


def build_html(data: dict, filters_text: str, anonymized: bool, notes: list[str]) -> str:
    o = data["overview"]
    kpis = [("Events", o["events"]), ("Sessions", o["sessions"]), ("Unique IPs", o["unique_ips"]),
            ("Subnets", o["unique_subnets"]), ("Login attempts", o["login_attempts"]),
            ("Commands", o["commands"]), ("Captured files", o["captured_files"])]
    kpi_html = "".join(f'<div class="kpi"><b>{v:,}</b><span>{esc(k)}</span></div>' for k, v in kpis)

    enriched = any(r["country"] for r in data["ips"])
    ip_headers = ["Connections", "IP", "First seen", "Last seen"] + (["Country", "ASN", "Abuse"] if enriched else [])
    ip_rows = []
    for r in data["ips"]:
        row = [r["connections"], ("raw", f'<span class="mono">{esc(r["ip"])}</span>'),
               r["first_seen"], r["last_seen"]]
        if enriched:
            row += [r["country"], r["asn"], "" if r["abuse_score"] is None else f"{r['abuse_score']}%"]
        ip_rows.append(row)

    attack_rows = [[("raw", f'<a href="{esc(t["url"])}">{esc(t["id"])}</a>'), t["phase"], t["name"],
                    t["sessions"]] for t in data["attack"]]

    campaign_rows = []
    for c in data["campaigns"][:15]:
        commands = "<br>".join(f"<code>{esc(_clip(cmd, 120))}</code>" for cmd in c["commands"][:8])
        if len(c["commands"]) > 8:
            commands += f'<br><span class="muted">… {len(c["commands"]) - 8} more</span>'
        campaign_rows.append([("raw", f'<span class="mono">{esc(c["id"])}</span>'), c["sessions"],
                              c["ips"], ", ".join(c["protocols"]), fmt_ts(c["first"]),
                              ("raw", commands)])

    download_rows = []
    for d in data["downloads"][:30]:
        vt = d["vt"]
        vt_text = "-"
        if vt:
            vt_text = f"{vt['malicious']}/{vt['total']} {vt['label']}" if vt.get("found") else "not in VirusTotal"
        source = "<br>".join(f"<code>{esc(_clip(u, 80))}</code>" for u in d["urls"][:3]) or \
            esc(d["filename"] or d["kind"])
        download_rows.append([("raw", f'<span class="mono">{esc(d["sha256"])}</span>'),
                              human_size(d["size"]), d["type"], d["sessions"], ("raw", source), vt_text])

    def counts(items, label):
        return html_table(["Count", label], [[n, ("raw", f"<code>{esc(v)}</code>")] for v, n in items], {0})

    s = []
    s.append(f'<h1>Cowrie honeypot report</h1><p class="sub">{esc(o["first_event"])} → '
             f'{esc(o["last_event"])} UTC · {esc(filters_text)}'
             f'{" · IPs anonymized" if anonymized else ""}</p>')
    s.append(f'<div class="kpis">{kpi_html}</div>')
    s.append('<h2>Connections per day</h2><div class="card">'
             + svg_columns(data["timeline"]["per_day"]) + "</div>")
    s.append('<div class="grid2"><div><h2>Hour of day (UTC)</h2><div class="card">'
             + svg_columns([(f"{h:02d}", n) for h, n in data["timeline"]["per_hour"]], 460, 190)
             + '</div></div><div><h2>Protocols</h2><div class="card">'
             + svg_hbars(data["protocols"], 90, 460) + "</div></div></div>")
    s.append('<h2>Top source IPs</h2><div class="card">' + html_table(ip_headers, ip_rows, {0}) + "</div>")
    s.append('<h2>Top source subnets</h2><div class="card">' + svg_hbars(data["subnets"]) + "</div>")
    s.append('<div class="grid2"><div><h2>Usernames</h2><div class="card">'
             + svg_hbars(data["usernames"], 150, 460) + '</div></div><div><h2>Passwords</h2><div class="card">'
             + svg_hbars(data["passwords"], 150, 460) + "</div></div></div>")
    s.append('<h2>Credential pairs</h2><div class="card">' + counts(data["credentials"], "username:password") + "</div>")
    s.append('<h2>Top commands</h2><div class="card">' + counts(data["commands"], "Command") + "</div>")
    s.append('<h2>MITRE ATT&amp;CK techniques</h2><div class="card">'
             + html_table(["ID", "Tactic", "Technique", "Sessions"], attack_rows, {3})
             + '<p class="note">Mapped automatically from command patterns and event types; '
               "review before quoting.</p></div>")
    s.append('<h2>Session behaviour</h2><div class="card">' + svg_hbars(data["behaviour"], 180)
             + '<p class="note">Heuristic: median time between commands under 1 s = automated, '
               "3 s or more = likely human.</p></div>")
    s.append('<h2>Campaigns</h2><div class="card">'
             + html_table(["ID", "Sessions", "IPs", "Protocol", "First seen", "Command sequence"],
                          campaign_rows, {1, 2})
             + '<p class="note">Sessions that ran exactly the same command sequence.</p></div>')
    s.append('<h2>Captured files</h2><div class="card">'
             + html_table(["SHA-256", "Size", "Type", "Sessions", "Source", "VirusTotal"], download_rows, {1, 3})
             + '<p class="note">Identified from the first bytes only. Never executed.</p></div>')
    s.append('<div class="grid2"><div><h2>Proxy attempts</h2><div class="card">'
             + counts(data["proxy"], "Destination") + '</div></div><div><h2>SSH clients</h2><div class="card">'
             + counts(data["clients"], "Client version") + "</div></div></div>")
    footer = " · ".join(notes)
    s.append(f'<footer>Generated {esc(fmt_ts(datetime.now(timezone.utc)))} UTC by cowrie-analyze '
             f'{__version__}{" · " + esc(footer) if footer else ""}</footer>')

    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>Cowrie honeypot report</title><style>{REPORT_CSS}</style></head>"
            f"<body><main>{''.join(s)}</main></body></html>")


# --------------------------------------------------------------------------
# Subcommand implementations
# --------------------------------------------------------------------------

def describe_filters(args) -> str:
    parts = []
    if args.since:
        parts.append(f"since {fmt_ts(args.since)}")
    if args.until:
        parts.append(f"until {fmt_ts(args.until)}")
    if args.protocol:
        parts.append(f"protocol {args.protocol}")
    if args.exclude_networks:
        parts.append(f"{len(args.exclude_networks)} excluded network(s)")
    return ", ".join(parts) or "all data"


def enrich_for(stats: Stats, args, top: int):
    """Run the optional lookups for the top IPs and captured files."""
    if not args.enrich:
        return {}, {}, {}, []
    enricher = Enricher(args.config_data["cache_file"], args.config_data["cache_ttl_days"])
    top_ips = [ip for ip, _ in stats.ips.most_common(top)]
    geo = enricher.geo(top_ips)
    abuse = {ip: enricher.abuse(ip) for ip in top_ips} if enricher.abuse_key else {}
    vt = {}
    if enricher.vt_key:
        hashes = [d.sha256 for d in sorted(stats.downloads.values(), key=lambda d: -len(d.sessions))][:top]
        uncached = [h for h in hashes if not enricher._cached("vt", h)]
        if uncached:
            warn(f"querying VirusTotal for {len(uncached)} file(s); free API allows 4/min, "
                 f"this can take ~{len(uncached) * 16}s")
        vt = {h: enricher.virustotal(h) for h in hashes}
    enricher.save()
    return geo, vt, abuse, enrichment_note(enricher)


def cmd_summary(args, p: Printer) -> int:
    stats = build_stats(args.logs, args.filters)
    top = args.top
    geo, vt, abuse, notes = enrich_for(stats, args, top)
    data = summary_data(stats, top, args.downloads_dir, args.anonymize, geo, vt, abuse)
    if args.json:
        print(json.dumps(data, indent=2, default=str))
        return 0
    sections = SECTIONS if not args.sections else args.sections
    print_summary(data, p, sections, top)
    if notes:
        print()
        print("  Enrichment: " + "; ".join(notes))
    return 0


def cmd_report(args, p: Printer) -> int:
    stats = build_stats(args.logs, args.filters)
    geo, vt, abuse, notes = enrich_for(stats, args, args.top)
    data = summary_data(stats, args.top, args.downloads_dir, args.anonymize, geo, vt, abuse)
    document = build_html(data, describe_filters(args), args.anonymize, notes)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(document)
    print(f"Report written to {args.output} ({len(document) / 1024:.0f} KB)")
    if not args.anonymize:
        print("Tip: use --anonymize before publishing the report anywhere public.")
    return 0


def cmd_ip(args, p: Printer) -> int:
    target = args.address
    if _ip(target) is None:
        raise SystemExit(f"error: not a valid IP address: {target}")
    # Pass 1: which sessions came from this IP?
    sessions = {e.get("session") for e in iter_events(args.logs, args.filters)
                if e.get("eventid") == "cowrie.session.connect" and e.get("src_ip") == target}
    if not sessions:
        print(f"No sessions from {p.ip(target)} in the selected data.")
        return 1
    # Pass 2: every event of those sessions
    stats = Stats()
    for event in iter_events(args.logs, args.filters):
        if event.get("session") in sessions:
            stats.add(event)

    p.title(f"Source IP {p.ip(target)}")
    behaviours = stats.behaviours()
    p.kv([("First seen", fmt_ts(stats.ip_first.get(target))),
          ("Last seen", fmt_ts(stats.ip_last.get(target))),
          ("Sessions", len(sessions)),
          ("Subnet", subnet_of(target)),
          ("Protocols", ", ".join(f"{k} ({v})" for k, v in stats.protocols.most_common())),
          ("Login attempts", stats.login_attempts),
          ("Behaviour", ", ".join(f"{k} ({v})" for k, v in behaviours.most_common()))])
    if args.enrich:
        enricher = Enricher(args.config_data["cache_file"], args.config_data["cache_ttl_days"])
        geo = enricher.geo([target]).get(target, {})
        abuse = enricher.abuse(target)
        enricher.save()
        p.section("Enrichment")
        rows = [("Country", f"{geo.get('country_name', '-')} ({geo.get('country', '-')})"),
                ("ASN", geo.get("asn", "-")), ("ISP", geo.get("isp", "-"))]
        if abuse:
            rows += [("AbuseIPDB score", f"{abuse['score']}% ({abuse['reports']} reports)"),
                     ("Usage type", abuse["usage"] or "-")]
        p.kv(rows)
    p.section("Credentials tried")
    p.table(["attempts", "username:password"],
            [[n, c] for c, n in stats.credentials.most_common(args.top)], right={0})
    p.section("Commands")
    p.table(["count", "command"], [[n, c] for c, n in stats.commands.most_common(args.top)],
            right={0}, max_width=100)
    techniques = stats.techniques()
    if techniques:
        p.section("ATT&CK techniques")
        p.table(["sessions", "id", "technique"],
                [[n, t.attack_id, t.name] for t, n in techniques.most_common()], right={0})
    if stats.downloads:
        p.section("Captured files")
        p.table(["sha256", "type", "url / filename"],
                [[d.sha256, identify_file(os.path.join(args.downloads_dir, d.sha256)),
                  ", ".join(sorted(d.urls)) or d.filename] for d in stats.downloads.values()],
                max_width=70)
    if stats.proxy_targets:
        p.section("Proxy attempts")
        p.table(["count", "destination"], [[n, d] for d, n in stats.proxy_targets.most_common()],
                right={0})
    p.section("Sessions")
    rows = [[s.id, fmt_ts(s.start), fmt_duration(s.duration), s.protocol, len(s.commands), s.behaviour()]
            for s in sorted(stats.sessions.values(), key=lambda s: s.start or datetime.min.replace(tzinfo=timezone.utc))]
    p.table(["session", "start", "duration", "proto", "cmds", "behaviour"], rows[-args.top * 2:], right={4})
    if len(rows) > args.top * 2:
        print(f"  (showing the last {args.top * 2} of {len(rows)}; use --top to see more)")
    print("\n  Rebuild one: analyze.py session <session-id>")
    return 0


def _describe_event(event: dict, p: Printer) -> tuple[str, str]:
    eid = event.get("eventid", "?")
    short = eid.replace("cowrie.", "")
    if eid == "cowrie.session.connect":
        return "CONNECT", (f"{p.ip(event.get('src_ip', '?'))}:{event.get('src_port', '?')} -> "
                           f"port {event.get('dst_port', '?')} ({event.get('protocol', '?')})")
    if eid == "cowrie.client.version":
        return "CLIENT", str(event.get("version", ""))
    if eid.startswith("cowrie.login."):
        status = "ok" if eid.endswith("success") else "FAILED"
        secret = event.get("password")
        if secret is None and event.get("fingerprint"):
            secret = f"<public key {event['fingerprint']}>"
        return "LOGIN", f"{status}  {event.get('username')} / {secret}"
    if eid == "cowrie.command.input":
        return "$", str(event.get("input", ""))
    if eid == "cowrie.command.failed":
        return "", f"(not emulated by Cowrie) {event.get('input', '')}"
    if eid == "cowrie.session.file_download":
        return "DOWNLOAD", f"{event.get('url', '')}  sha256={event.get('shasum', '')[:16]}…"
    if eid == "cowrie.session.file_download.failed":
        return "DOWNLOAD", f"failed: {event.get('url', '')}"
    if eid == "cowrie.session.file_upload":
        return "UPLOAD", f"{event.get('filename', '')}  sha256={event.get('shasum', '')[:16]}…"
    if eid == "cowrie.direct-tcpip.request":
        return "PROXY", f"tunnel request to {event.get('dst_ip')}:{event.get('dst_port')}"
    if eid == "cowrie.session.closed":
        ms = event.get("duration_ms")
        seconds = ms / 1000 if isinstance(ms, (int, float)) else event.get("duration")
        try:
            seconds = float(seconds) if seconds is not None else None
        except (TypeError, ValueError):
            seconds = None
        return "CLOSE", f"after {fmt_duration(seconds)}"
    if eid == "cowrie.log.closed":
        return "TTYLOG", str(event.get("ttylog", ""))
    return short, str(event.get("message", ""))[:100]


SKIP_IN_TIMELINE = {"cowrie.client.kex", "cowrie.command.success", "cowrie.client.size",
                    "cowrie.session.params", "cowrie.telnet.option", "cowrie.client.var"}


def cmd_session(args, p: Printer) -> int:
    wanted = args.session_id
    events = [e for e in iter_events(args.logs, Filters(exclude=args.filters.exclude))
              if str(e.get("session", "")).startswith(wanted)]
    if not events:
        print(f"No events for session '{wanted}'.")
        return 1
    ids = {e.get("session") for e in events}
    if len(ids) > 1:
        print(f"'{wanted}' matches {len(ids)} sessions; give more characters:")
        for sid in sorted(ids)[:20]:
            print(f"  {sid}")
        return 1
    events.sort(key=lambda e: e.get("timestamp", ""))
    stats = Stats()
    for e in events:
        stats.add(e)
    session = next(iter(stats.sessions.values()))
    p.title(f"Session {session.id}")
    p.kv([("Source", p.ip(session.src_ip)), ("Protocol", session.protocol),
          ("Start", fmt_ts(session.start)), ("Duration", fmt_duration(session.duration)),
          ("Behaviour", session.behaviour()),
          ("ATT&CK", ", ".join(sorted(t.attack_id for t in session.techniques)) or "-")])
    p.section("Timeline")
    start = parse_ts(events[0].get("timestamp"))
    for event in events:
        if event.get("eventid") in SKIP_IN_TIMELINE and not args.verbose:
            continue
        ts = parse_ts(event.get("timestamp"))
        offset = f"+{(ts - start).total_seconds():7.2f}s" if ts and start else "         "
        label, text = _describe_event(event, p)
        clock = ts.strftime("%H:%M:%S") if ts else "--:--:--"
        print(f"  {clock} {offset}  {label:<9} {_clip(text, 110)}")
    return 0


def cmd_campaigns(args, p: Printer) -> int:
    stats = build_stats(args.logs, args.filters)
    campaigns = stats.campaigns(args.min_sessions)
    if args.json:
        print(json.dumps(campaigns, indent=2, default=str))
        return 0
    p.title(f"Campaigns: same command sequence in {args.min_sessions}+ sessions")
    if not campaigns:
        print("  (none)")
        return 0
    for c in campaigns[:args.top]:
        p.section(f"Campaign {c['id']}  -  {c['sessions']} sessions from {c['ips']} IPs "
                  f"in {c['subnets']} subnets ({', '.join(c['protocols'])})")
        p.kv([("First seen", fmt_ts(c["first"])), ("Last seen", fmt_ts(c["last"])),
              ("ATT&CK", ", ".join(c["techniques"]) or "-")])
        for i, command in enumerate(c["commands"][:15], 1):
            print(f"    {i:>2}. {_clip(command, 100)}")
        if len(c["commands"]) > 15:
            print(f"        … {len(c['commands']) - 15} more commands")
    return 0


def cmd_iocs(args, p: Printer) -> int:
    stats = build_stats(args.logs, args.filters)
    show = anonymize_ip if args.anonymize else (lambda ip: ip)
    rows = []
    for ip, n in stats.ips.most_common():
        rows.append(("ip", show(ip), n, fmt_ts(stats.ip_first.get(ip)), fmt_ts(stats.ip_last.get(ip))))
    urls: Counter = Counter()
    url_first: dict = {}
    for d in stats.downloads.values():
        for url in d.urls:
            urls[url] += len(d.sessions)
            url_first[url] = d.first
    for url, n in stats.failed_downloads.items():
        urls[url] += n
        url_first.setdefault(url, stats.failed_first.get(url))
    for url, n in urls.most_common():
        rows.append(("url", url, n, fmt_ts(url_first.get(url)), ""))
    for d in sorted(stats.downloads.values(), key=lambda d: -len(d.sessions)):
        rows.append(("sha256", d.sha256, len(d.sessions), fmt_ts(d.first), fmt_ts(d.last)))
    for target, n in stats.proxy_targets.most_common():
        rows.append(("proxy-destination", target, n, "", ""))

    if args.format == "json":
        text = json.dumps([dict(zip(["type", "value", "count", "first_seen", "last_seen"], r))
                           for r in rows], indent=2)
    elif args.format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["type", "value", "count", "first_seen", "last_seen"])
        writer.writerows(rows)
        text = buffer.getvalue()
    else:
        lines = []
        for kind in ("ip", "url", "sha256", "proxy-destination"):
            values = [r[1] for r in rows if r[0] == kind]
            if values:
                lines.append(f"# {kind} ({len(values)})")
                lines.extend(values)
                lines.append("")
        text = "\n".join(lines)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print(f"{len(rows)} indicators written to {args.output}")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

SUBCOMMANDS = {"summary", "ip", "session", "campaigns", "iocs", "report"}


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("data and filters")
    g.add_argument("--config", help="TOML config file (default: ./cowrie-analyze.toml or "
                                    "~/.config/cowrie-analyze.toml)")
    g.add_argument("--logs", help="glob pattern of Cowrie JSON logs")
    g.add_argument("--downloads-dir", help="directory with captured files")
    g.add_argument("--since", type=parse_when, help="only events after this (24h, 7d, 2026-12-20, …)")
    g.add_argument("--until", type=parse_when, help="only events before this")
    g.add_argument("--protocol", choices=["ssh", "telnet"], help="only this protocol")
    g.add_argument("--exclude-ip", action="append", default=[], metavar="IP/NET",
                   help="ignore this IP or network (repeatable), e.g. your own test IPs")
    o = common.add_argument_group("output")
    o.add_argument("--top", type=int, help="how many items per list (default 10)")
    o.add_argument("--anonymize", action="store_true", help="mask the host part of source IPs")
    o.add_argument("--enrich", action="store_true",
                   help="look up GeoIP/ASN, AbuseIPDB and VirusTotal (needs internet; cached)")
    o.add_argument("--no-color", action="store_true", help="disable colours")

    parser = argparse.ArgumentParser(
        prog="analyze.py", description="Analyse Cowrie honeypot JSON logs (read-only).",
        epilog="Run 'analyze.py <subcommand> --help' for the options of each subcommand.")
    parser.add_argument("--version", action="version", version=f"cowrie-analyze {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="subcommand")

    s = sub.add_parser("summary", parents=[common], help="overview of everything (default)")
    s.add_argument("--sections", type=lambda v: [x.strip() for x in v.split(",") if x.strip()],
                   help="comma-separated: " + ",".join(SECTIONS))
    s.add_argument("--json", action="store_true", help="machine-readable output")

    s = sub.add_parser("ip", parents=[common], help="investigate one source IP")
    s.add_argument("address")

    s = sub.add_parser("session", parents=[common], help="rebuild one session as a timeline")
    s.add_argument("session_id", help="session id (a unique prefix is enough)")
    s.add_argument("-v", "--verbose", action="store_true", help="show every event")

    s = sub.add_parser("campaigns", parents=[common], help="sessions sharing a command sequence")
    s.add_argument("--min-sessions", type=int, default=3)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("iocs", parents=[common], help="export indicators of compromise")
    s.add_argument("--format", choices=["txt", "csv", "json"], default="txt")
    s.add_argument("-o", "--output", help="write to a file instead of the screen")

    s = sub.add_parser("report", parents=[common], help="write a self-contained HTML report")
    s.add_argument("-o", "--output", default="report.html")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv = ["summary", *argv]
    parser = build_parser()
    args = parser.parse_args(argv)

    config = load_config(args.config)
    args.config_data = config
    args.logs = args.logs or config["log_pattern"]
    args.downloads_dir = os.path.expanduser(args.downloads_dir or config["downloads_dir"])
    args.top = args.top or int(config["top"])
    args.exclude_networks = parse_networks([*config.get("exclude_ips", []), *args.exclude_ip])
    args.filters = Filters(args.since, args.until, args.protocol, args.exclude_networks)
    if args.since and args.until and args.since > args.until:
        parser.error("--since is after --until")

    color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    printer = Printer(color, args.anonymize)
    handlers = {"summary": cmd_summary, "ip": cmd_ip, "session": cmd_session,
                "campaigns": cmd_campaigns, "iocs": cmd_iocs, "report": cmd_report}
    if getattr(args, "sections", None):
        unknown = [x for x in args.sections if x not in SECTIONS]
        if unknown:
            parser.error(f"unknown section(s): {', '.join(unknown)}. Choose from: {', '.join(SECTIONS)}")
    try:
        return handlers[args.command](args, printer)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:  # e.g. piping into head
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
