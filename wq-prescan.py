#!/usr/bin/env python3
"""wq-prescan.py <game-dir> [--start <relative exe>]

Static checks on <game-dir>/game before the game is allowed to start. Standard library only,
nothing is executed. Prints tab-separated lines:

    FINDING <kind> <points> <message>
    SCORE   <total>  <kinds, comma separated>

A kind counts once however many files hit it, so a game with thirty UPX'd DLLs scores the same as
one with a single UPX'd DLL. The caller blocks the launch when SCORE reaches its threshold.
These are signals, not verdicts: each one alone is common in honest games.
"""
import json
import math
import os
import re
import shlex
import shutil
import signal
import struct
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import sys
import tempfile
import time
import glob
import hashlib
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wq_indicators as ind

TIME_CAP = float(os.environ.get("PRESCAN_TIME_CAP", "60"))
MAX_EXAMPLES = 3

PE_EXT = {".exe", ".dll", ".scr", ".com", ".sys", ".asi", ".ocx", ".cpl"}
ASSET_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ogg", ".wav", ".mp3", ".flac", ".mp4", ".webm", ".ogv", ".avi",
             ".ttf", ".otf", ".woff", ".woff2", ".pak", ".bank", ".assets", ".unity3d", ".dds", ".tga", ".psd", ".zip", ".7z", ".rar"}
DATA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
            ".ini", ".cfg", ".json", ".xml", ".mp3", ".ogg", ".wav", ".mp4", ".zip", ".rar", ".7z"}
SCRIPTLIKE_EXT = {".scr", ".pif", ".hta", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".cpl"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|zip|rar|7z)"
                        r"\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|lnk|hta)$", re.I)
HIDDEN_NAME = re.compile("[\u202a-\u202e\u2066-\u2069\u061c\u200b-\u200f\u2028\u2029\u2060-\u2064\u206a-\u206f"
                         "\ufeff\u00ad\u180e\u2800\ufff9-\ufffb\U000e0000-\U000e007f]")

PACKER_UPX = {"upx0", "upx1", "upx2", ".upx0", ".upx1"}
PACKER_PROTECT = {".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", ".aspack",
                  ".adata", ".petite", ".mpress1", ".mpress2", ".perplex", ".taz", ".nsp0", ".nsp1"}

INJECT = {"writeprocessmemory", "createremotethread", "createremotethreadex", "virtualallocex",
          "ntunmapviewofsection", "queueuserapc", "setthreadcontext", "ntcreatethreadex",
          "rtlcreateuserthread", "ntwritevirtualmemory"}
DOWNLOAD = {"urldownloadtofilea", "urldownloadtofilew", "urldownloadtocachefilea", "urldownloadtocachefilew"}
RUNS_PROGRAM = {"createprocessa", "createprocessw", "winexec", "shellexecutea", "shellexecutew",
                "shellexecuteexa", "shellexecuteexw"}

POINTS = {
    "double_ext": 3, "odd_name": 3, "inject": 3, "dropper": 3, "shell_net": 3,
    "packed_entropy": 2, "packer_protect": 2, "disguised": 2, "scriptlike": 2, "shell_persist": 2,
    "packer_upx": 1,
    "capa_persist": 2, "capa_keylog": 3, "die_packed": 0,
    "dotnet_framework": 0, "dotnet_protected": 0,
    "capa_cred": 3, "capa_destroy": 3, "capa_c2": 2, "capa_inject": 2,
    "big_blob": 2,
    "pe_wx_section": 1, "pe_unpack_stub": 2, "pe_odd_entry": 2, "pe_thin_imports": 2, "pe_embedded": 1,
    "ind_c2_service": 3, "ind_stealer": 3, "ind_ransom": 3, "ind_lolbin": 3,
    "ind_persist": 1, "ind_anti_analysis": 1, "ind_rat_words": 2,
    "ind_payload_desc": 3, "ind_revshell": 3, "ind_linux_dropper": 3, "ind_linux_persist": 2,
    "script_decode_exec": 3, "fork_bomb": 3, "mal_name": 3, "mal_name_weak": 1,
    # YARA matches promoted to score
    "yara_vmdetect": 2, "yara_encrypted": 3, "yara_ransomware": 5,
    # ATT&CK T1059.004 cumulative chain
    "attack_chain_t1059": 4,
    # ELF capability detection
    "capa_exec": 3, "capa_write": 2, "capa_net": 3,
}
BLOB_MIN = 1 << 20
BLOB_ENTROPY = 7.5

SHELL_NET = [
    re.compile(r"(curl|wget)\b[^\n|]{0,2000}\|\s*(sudo\s+)?(ba|z)?sh\b"),
    re.compile(r"base64\s+(-d|--decode)[^\n]{0,2000}\|\s*(ba|z)?sh\b"),
    re.compile(r"\bnc\b[^\n]{0,2000}\s-e\b|\bncat\b[^\n]{0,2000}(-e\b|--exec)"),
    re.compile(r"exec\s+\d+<>\s*/dev/(tcp|udp)/|/dev/(tcp|udp)/[a-zA-Z0-9.-]+/\d+"),
    re.compile(r"exec\s+-a\s+['\"]?[a-zA-Z0-9_-]+['\"]?\s+"),
    re.compile(r"\bsetsid\b[^\n]{0,200}\bexec\s+-a\b"),
    re.compile(r"\bdd\b[^\n]{0,100}\bof=[\"']?\$0"),
]
SHELL_PERSIST = re.compile(r"\bcrontab\b|authorized_keys|\.ssh/id_|/etc/(passwd|shadow|sudoers)"
                           r"|\.bashrc|\.zshrc|\.bash_profile|systemctl\s+--user|\.config/autostart"
                           r"|\.local/share/|\.desktop\b|\.icon\b")
SHELL_WRITE = re.compile(r"(?:(?<!\d)>>?(?!&))|&>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b"
                         r"|\bsed\s+-i|\bcrontab\s+(?:-\s*(?:$|[|;&])|[^-\s])|\benable\b|\bchmod\b")

NET_CONN = re.compile(r"\.connect\(|fsockopen|TCPSocket\.new|net\.connect|new\s+Socket", re.I)
PY_SHELL = re.compile(r"dup2\([^)\n]{0,40}fileno|pty\.spawn|/bin/(?:ba|da|z)?sh[\"']?\s*,?\s*[\"']?-i\b|shell_exec|passthru|proc_open"
                      r"|\b(?:exec|spawn|popen|system)\s*\(?\s*[\"']/bin/(?:ba|da|z)?sh", re.I)
DECODE_EXEC = re.compile(r"\b(?:exec|eval)\s*\(\s*(?:[a-z_.]*decompress\(\s*)?(?:base64\.)?b64decode|\b(?:exec|eval)\s*\(\s*marshal\.loads"
                         r"|\bmarshal\.loads\(\s*(?:zlib\.)?(?:decompress|b64decode)|\beval\s*\(\s*(?:atob|string\.fromcharcode)|\beval\s*\(\s*base64_decode\("
                         r"|\beval\s*\(\s*gzinflate\s*\(\s*base64_decode", re.I)
FORK_BOMB = re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|while\s+(?:true|:)[^\n;]{0,10};?\s*do[^\n]{0,60}\$0\s*&"
                       r"|while\s+True\s*:\s*\n?\s*os\.fork\(\)|\bfork\s+while\s+1|for\s*\(\s*;\s*;\s*\)\s*\{?\s*fork\(\)", re.I)
MAL_NAME = re.compile(r"reverse[_ -]?shell|revshell|keylog|backdoor|stealer|ransom|rootkit|meterpreter|mimikatz|webshell|botnet|cryptolocker"
                      r"|(?<![a-z])rat(?![a-z])|trojan", re.I)
NAME_WEAK = re.compile(r"payload|exploit|dropper|implant|beacon|spawner", re.I)
ELF_SKIP = re.compile(r"(?:libcef\S*|libnss\S*|libsoup\S*|libsentry\S*|crashpad_handler|libvulkan\S*|libllvm\S*|libgallium\S*|libmono\S*|"
                      r"libcoreclr\S*|libicu\S*|libqt\S*|libpsl\S*|libpython\S*|libssl\S*|libcrypto\S*|libgnutls\S*|libcurl\S*|libwebkit\S*|libnode\S*)", re.I)
if os.environ.get("PRESCAN_ELF_SKIP"):
    try:
        _extra = re.compile(os.environ["PRESCAN_ELF_SKIP"], re.I)
        _base_skip = ELF_SKIP
        class _Skip:
            @staticmethod
            def match(name):
                return _base_skip.match(name) or _extra.match(name)
        ELF_SKIP = _Skip
    except re.error:
        pass

capa_stats = {"cached": 0, "ok": 0, "fail": 0, "timeout": 0, "big": 0, "unreached": 0, "why": "", "names": set(), "ns": Counter()}
findings = {}
counts = Counter()

_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u061c\u200b-\u200f\u2028\u2029\u2060-\u2064\u206a-\u206f"
                     "\ufeff\u00ad\u180e\u2800\ufff9-\ufffb\U000e0000-\U000e007f]")


def _safe(text):
    out = []
    for ch in str(text):
        o = ord(ch)
        if 0xDC80 <= o <= 0xDCFF:
            out.append("\\x%02x" % (o - 0xDC00))
        elif 0xD800 <= o <= 0xDFFF or _UNSAFE.match(ch):
            out.append("<U+%04X>" % o)
        else:
            out.append(ch)
    return "".join(out)


def add(kind, example):
    counts[kind] += 1
    ex = findings.setdefault(kind, [])
    if len(ex) < MAX_EXAMPLES:
        ex.append(_safe(example))


def entropy(buf):
    if not buf:
        return 0.0
    n = len(buf)
    return -sum(c / n * math.log2(c / n) for c in Counter(buf).values())


def read_cstr(f, off, limit=80):
    f.seek(off)
    raw = f.read(limit)
    return raw.split(b"\0", 1)[0].decode("latin1", "replace")


def parse_pe(path, size):
    with open(path, "rb") as f:
        head = f.read(64)
        if len(head) < 64 or head[:2] != b"MZ":
            return None
        pe_off = struct.unpack("<I", head[0x3C:0x40])[0]
        if pe_off + 24 > size:
            return None
        f.seek(pe_off)
        hdr = f.read(24)
        if hdr[:4] != b"PE\0\0":
            return None
        nsec, = struct.unpack("<H", hdr[6:8])
        optsz, = struct.unpack("<H", hdr[20:22])
        opt = f.read(optsz)
        if len(opt) < 2:
            return None
        plus = struct.unpack("<H", opt[:2])[0] == 0x20B
        entry_rva = struct.unpack("<I", opt[16:20])[0] if len(opt) >= 20 else 0
        dd = 112 if plus else 96
        imp_rva = 0
        if len(opt) >= dd + 16 and struct.unpack("<I", opt[dd - 4:dd])[0] > 1:
            imp_rva = struct.unpack("<I", opt[dd + 8:dd + 12])[0]
        sections = []
        for _ in range(min(nsec, 96)):
            s = f.read(40)
            if len(s) < 40:
                break
            name = s[:8].rstrip(b"\0").decode("latin1", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack("<IIII", s[8:24])
            flags, = struct.unpack("<I", s[36:40])
            sections.append((name, vsize, vaddr, rawsize, rawptr, flags))

        def to_off(rva):
            for _n, vs, va, rs, rp, _fl in sections:
                if va <= rva < va + max(vs, rs):
                    return rp + rva - va
            return None

        imports, dlls = set(), []
        off = to_off(imp_rva) if imp_rva else None
        step = 8 if plus else 4
        for i in range(512 if off is not None else 0):
            f.seek(off + i * 20)
            d = f.read(20)
            if len(d) < 20 or d == b"\0" * 20:
                break
            oft, _t, _fc, name_rva, ft = struct.unpack("<IIIII", d)
            noff = to_off(name_rva)
            if noff is not None:
                dlls.append(read_cstr(f, noff).lower())
            toff = to_off(oft or ft)
            if toff is None:
                continue
            for j in range(4096):
                f.seek(toff + j * step)
                raw = f.read(step)
                if len(raw) < step:
                    break
                val = int.from_bytes(raw, "little")
                if val == 0:
                    break
                if val >> (step * 8 - 1):
                    continue
                hoff = to_off(val)
                if hoff is not None:
                    imports.add(read_cstr(f, hoff + 2, 64).lower())
        hot = []
        for name, _vs, _va, rs, rp, fl in sections:
            if fl & 0x20000000 and rs >= 65536:
                f.seek(rp)
                e = entropy(f.read(min(rs, 1 << 20)))
                if e >= 7.2:
                    hot.append((name, e))
        blob = None
        if sections:
            raw_end = max(sec[4] + sec[3] for sec in sections)
            if size - raw_end >= BLOB_MIN:
                f.seek(raw_end)
                e = entropy(f.read(1 << 20))
                if e >= BLOB_ENTROPY:
                    blob = (size - raw_end, e)
        return {"sections": [s[0] for s in sections], "imports": imports, "dlls": dlls, "hot": hot,
                "dotnet": "mscoree.dll" in dlls, "blob": blob, "secinfo": sections, "entry": entry_rva,
                "size": size}


def check_pe(rel, info):
    names = {n.lower() for n in info["sections"]}
    if names & PACKER_UPX:
        add("packer_upx", rel)
    if names & PACKER_PROTECT:
        add("packer_protect", rel)
    if info["hot"] and not info["dotnet"]:
        add("packed_entropy", "%s (entropy %.1f in %s)" % (rel, info["hot"][0][1], info["hot"][0][0]))
    if info["dotnet"]:
        # a Unity game's <name>_Data/Managed/*.dll run on the game's own bundled Mono, never on Wine's, so the
        # "Wine's Mono may not run it" note is wrong there (and was 160+ lines of noise for every Unity game)
        if not UNITY_MANAGED.search(rel.replace("\\", "/")):
            add("dotnet_framework", rel)
        if info["hot"]:
            add("dotnet_protected", "%s (entropy %.1f in %s)" % (rel, info["hot"][0][1], info["hot"][0][0]))
    if info.get("blob"):
        add("big_blob", "%s (%.1f MiB, entropy %.1f)" % (rel, info["blob"][0] / 1048576, info["blob"][1]))
    flagged = bool(names & (PACKER_UPX | PACKER_PROTECT) or (info["hot"] and not info["dotnet"]) or info.get("blob"))
    for kind, text in ind.pe_structure_flags(info.get("secinfo") or [], info.get("entry", 0), info["imports"],
                                             info["dotnet"], info.get("size", 0)).items():
        add(kind, "%s (%s)" % (rel, text))
        flagged = True
    imp = info["imports"]
    if "writeprocessmemory" in imp and len(imp & INJECT) >= 3:
        add("inject", rel)
        flagged = True
    if imp & DOWNLOAD and imp & RUNS_PROGRAM:
        add("dropper", rel)
        flagged = True
    return flagged


UNITY_MANAGED = re.compile(r"_Data/Managed/", re.I)
REDIST_DIR = re.compile(r"(?:^|/)(?:_?commonredist|redist\w*|directx|vcredist\w*|dotnet\w*|support)(?:/|$)", re.I)


def capa_prio(rel, info, is_start, ext, flagged):
    """Queue order for capa / DIE (lower first; the queue is then sorted smallest file first). It used to be
    start exe, other .exe, then everything else by size, so the 160-odd tiny managed .NET assemblies of a Unity game
    (capa can say little about them) took the file slots before the native DLLs and a packed steam_api64.dll was never
    looked at. Now: start exe, then anything that already looked packed/unpacking/injecting, then ordinary programs,
    then redistributable installers, and managed assemblies last."""
    if is_start:
        return 0
    if flagged:
        return 1
    if info.get("dotnet"):
        return 4
    if REDIST_DIR.search(rel.replace("\\", "/")):
        return 3
    return 1 if ext == ".exe" else 2


str_jobs = []      # (path, rel, size, want_embedded): the string scan runs after the walk, spread over a few processes


def check_strings(path, rel, size, want_embedded=False):
    str_jobs.append((path, rel, size, want_embedded))


def run_string_jobs():
    """The queued string scans, several files at once (wq_indicators.scan_many); the findings are added in walk order."""
    if not str_jobs:
        return
    _progress("static", 0, 0, "scanning %d file(s) for suspicious strings" % len(str_jobs))
    results = ind.scan_many([(p, sz, we) for p, _r, sz, we in str_jobs], ind.scan_workers(), DEADLINE)
    for (_p, rel, _sz, _we), (found, embedded) in zip(str_jobs, results):
        for cat, fams in found.items():
            add("ind_" + cat, "%s [%s]" % (rel, ", ".join(fams[:4])))
        if embedded:
            add("pe_embedded", "%s (%d)" % (rel, embedded))
    del str_jobs[:]


def _looks_text(path):
    try:
        with open(path, "rb") as f:
            return b"\0" not in f.read(4096)
    except OSError:
        return False


def check_script(path, rel):
    try:
        with open(path, "rb") as f:
            text = f.read(1 << 20).decode("utf-8", "replace")
    except OSError:
        return
    if any(p.search(text) for p in SHELL_NET):
        add("shell_net", rel)
    elif NET_CONN.search(text) and PY_SHELL.search(text):
        add("shell_net", rel)
    if DECODE_EXEC.search(text):
        add("script_decode_exec", rel)
    if FORK_BOMB.search(text):
        add("fork_bomb", rel)
    if not (rel.lower().endswith((".sh", ".bash", ".zsh")) or re.match(r"#!\s*\S*(?:ba|z|da|k)?sh\b|#!\s*/usr/bin/env\s+(?:ba|z|da|k)?sh\b", text[:80])):
        return
    if any(SHELL_PERSIST.search(line) and SHELL_WRITE.search(line) for line in text.splitlines()):
        add("shell_persist", rel)


# --- YARA Log Scanner ---
def check_yara_logs(gamedir):
    """Read all recent YARA logs and add scores for matched rules."""
    logs = glob.glob(os.path.join(gamedir, "logs", "yara-*.log"))
    # Only the newest scan counts. Every older log is kept for 30 days, and a match in one of them (a file you have
    # since removed, a rule that was since fixed) used to keep adding points to every later launch.
    logs = sorted(logs, key=lambda p: (os.path.getmtime(p), p))[-1:] if logs else []
    if not logs:
        return
    found_vm = False
    found_enc = False
    found_ransom = False
    # The raw log lists every match, including rules the user put in yara-ignore*.txt, and used to be searched as one
    # big string, so an ignored rule (or a file whose NAME contained "RANSOMWARE") still added points. Now only the
    # rule-name column of real "rule path" lines is looked at, and ignored rules are skipped.
    ignored = set()
    for il in ("yara-ignore.txt", "yara-ignore.local.txt"):
        try:
            with open(os.path.join(HERE_DIR, il), "r", errors="replace") as f:
                for l in f:
                    l = l.split("#", 1)[0].strip()
                    if l:
                        ignored.add(l)
        except OSError:
            pass
    rule_line = re.compile(r"^([A-Za-z0-9_]+) /")
    for logfile in logs:
        try:
            with open(logfile, "r", errors="replace") as f:
                for line in f:
                    m = rule_line.match(line)
                    if not m or m.group(1) in ignored:
                        continue
                    rule = m.group(1)
                    if "vmdetect" in rule:
                        found_vm = True
                    if "DetectEncryptedVariants" in rule or "ELF_High_Entropy" in rule:
                        found_enc = True
                    if ("RANSOMWARE" in rule or "MIRAI" in rule or "MassHunt" in rule or "CYFARE" in rule
                            or "ELF_Obfuscated_Ransom_String" in rule):
                        found_ransom = True
        except OSError:
            pass
    if found_vm:
        add("yara_vmdetect", "cached YARA log")
    if found_enc:
        add("yara_encrypted", "cached YARA log")
    if found_ransom:
        add("yara_ransomware", "cached YARA log")
# --- END YARA Log Scanner ---


EXT_TIMEOUT = float(os.environ.get("PRESCAN_EXTERNAL_TIMEOUT", "120"))
EXT_MAX = int(os.environ.get("PRESCAN_EXTERNAL_MAX", "10"))
EXT_BUDGET = float(os.environ.get("PRESCAN_EXTERNAL_BUDGET", "180"))
CAPA_MAX_MB = float(os.environ.get("PRESCAN_CAPA_MAX_MB", "30"))
CAPA_TIMEOUT = float(os.environ.get("PRESCAN_CAPA_TIMEOUT") or EXT_TIMEOUT)   # per file; game.conf CAPA_TIMEOUT


def _ext_workers():
    """How many capa / Detect It Easy runs go at once. capa is single-threaded, so one run uses one core; with several
    files queued the rest of the CPU sat idle. PRESCAN_EXTERNAL_WORKERS = a number, or auto (default): half the
    cores, at most 4, and no more than one per ~1.5 GB of free RAM (a big file makes capa take about that much)."""
    v = os.environ.get("PRESCAN_EXTERNAL_WORKERS", "auto").strip()
    if v.isdigit() and int(v) >= 1:
        return min(int(v), 16)
    try:
        n = max(1, (os.cpu_count() or 2) // 2)
    except (OSError, ValueError):
        n = 1
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    n = min(n, max(1, int(line.split()[1]) // 1_500_000))   # kB
                    break
    except (OSError, ValueError, IndexError):
        pass
    return max(1, min(n, 4))


EXT_WORKERS = _ext_workers()
# The shared state (findings, capa_stats, the cache) is only touched with _lk held. It is let go only while a child
# process runs (see _run_limited), which is the one slow part, so workers overlap there and nowhere else.
_lk = threading.RLock()
_par = False            # True while run_external_queue runs more than one worker: the budget is then wall-clock
_q_t0 = 0.0
_q_base = 0.0
ext_spent = 0.0
CAPA_BIN = (os.environ.get("PRESCAN_CAPA_BIN") or shutil.which("capa")) if os.environ.get("PRESCAN_CAPA", "auto") != "0" else None
HERE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPA_RULES = os.environ.get("PRESCAN_CAPA_RULES") or os.path.join(HERE_DIR, "third_party", "capa-rules")
CAPA_SIGS = os.environ.get("PRESCAN_CAPA_SIGS") or os.path.join(HERE_DIR, "third_party", "capa-sigs")
CAPA_EXTRA = shlex.split(os.environ.get("PRESCAN_CAPA_ARGS", ""))
DEADLINE = None
DIE_BIN = (os.environ.get("PRESCAN_DIE_BIN") or shutil.which("diec")) if os.environ.get("PRESCAN_DIE", "auto") != "0" else None
CAPA_KINDS = [
    (("persistence/",), "capa_persist"),
    (("collection/keylog",), "capa_keylog"),
    (("collection/browser", "collection/password-manager", "collection/acquire-credentials",
      "collection/get-steam-token"), "capa_cred"),
    (("impact/",), "capa_destroy"),
    (("communication/",), "capa_c2"),
    (("host-interaction/process/inject",), "capa_inject"),
    (("host-interaction/process/create",), "capa_exec"),
    (("host-interaction/file-system/write",), "capa_write"),
    (("communication/named-pipe", "communication/socket"), "capa_net"),
]
DIE_PACKED = re.compile(r"\b(Packer|Protector)\s*:", re.I)
ext_runs = 0


def _run_limited(cmd, timeout):
    held = _lk._is_owned()
    if held:
        _lk.release()       # let the other workers run their children meanwhile
    try:
        return _run_limited_locked(cmd, timeout)
    finally:
        if held:
            _lk.acquire()


def _run_limited_locked(cmd, timeout):
    with tempfile.TemporaryFile() as errf:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf, text=True,
                                errors="replace", start_new_session=True)
        timed_out = False
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (OSError, ProcessLookupError):
                proc.kill()
            try:
                proc.communicate(timeout=5)
            except (subprocess.TimeoutExpired, ValueError, OSError):
                pass
            out = ""
        why = ""
        try:
            errf.seek(0, 2)
            errf.seek(max(0, errf.tell() - 2000))
            lines = [l.strip() for l in errf.read().decode("utf-8", "replace").replace("\r", "\n").split("\n") if l.strip()]
            why = re.sub(r"[\x00-\x1f\x7f]+", " ", lines[-1])[:160] if lines else ""
        except (OSError, ValueError):
            pass
        return out, timed_out, why


def _ext_spent_now():
    return _q_base + (time.monotonic() - _q_t0) if _par else ext_spent


def _spend(dt):
    """Sequential runs add up their own time. With workers the budget is wall-clock instead (a sum over workers would
    use it up N times too fast and give no gain)."""
    global ext_spent
    if not _par:
        ext_spent += dt


def _ext_timeout(per_file=None):
    left = EXT_BUDGET - _ext_spent_now()
    return 0 if left < 5 else min(EXT_TIMEOUT if per_file is None else per_file, left)


ext_queue = []      # (priority, size, path, rel): capa / Detect It Easy run after the walk, most important file first


def _progress(phase, done=0, total=0, label="", item_start=0, limit=0):
    """One PROGRESS line on stderr. This script's stdout is only read once it exits, so without these a capa run of a
    few minutes looks like a hang; wq-prescan.sh relays them to the log and to the progress bar in wq-ui. Never fatal."""
    try:
        label = re.sub(r"[\x00-\x1f\x7f\s]+", " ", _safe(label)).strip()[:100] or "-"
        sys.stderr.write("PROGRESS\t%s\t%d\t%d\t%s\t%d\t%d\n" % (phase, done, total, label, int(item_start), int(limit)))
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def run_external(path, rel, prio=2):
    """Queue a file for capa / Detect It Easy. They used to run in directory order inside the walk, so the first ten
    DLLs found used up the file limit and the time, and the game's own .exe was often never looked at."""
    if not (CAPA_BIN or DIE_BIN):
        return
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    ext_queue.append((prio, size, path, rel))


# capa result cache. capa's answer depends only on the file's bytes, capa itself and its rules, and it takes minutes,
# so it is kept per game in <game>/.capa-cache (read here, inside the read-only jail; wq-prescan.sh writes it from the
# CAPACACHE lines printed at the end). A file that ran out of time is remembered too, so a 120s timeout is not paid at
# every launch: it is tried again only when the time limit has been raised. PRESCAN_CAPA_CACHE=0 (CAPA_HASH_CACHE=0 in
# config.sh) switches this off. Lines: sha256 TAB ident TAB ok|timeout TAB seconds-limit TAB {"rule name":"namespace"}
CAPA_CACHE_ON = os.environ.get("PRESCAN_CAPA_CACHE", "1") != "0"
GAME_ROOT = ""
_capa_cache = None
_capa_ident_v = None
capa_cache_new = []      # (sha256, status, limit, {rule: namespace}) found this run


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _capa_ident():
    """Which capa, rules, signatures and options a cached result belongs to: any change makes old results unusable."""
    global _capa_ident_v
    if _capa_ident_v is None:
        h = hashlib.sha256()

        def add(p):
            try:
                st = os.stat(p)
                h.update(("%s|%d|%d\n" % (p, st.st_size, st.st_mtime_ns)).encode("utf-8", "replace"))
            except OSError:
                h.update(("%s|missing\n" % p).encode("utf-8", "replace"))
        add(CAPA_BIN)
        h.update(" ".join(CAPA_EXTRA).encode("utf-8", "replace"))
        for d in (CAPA_RULES, CAPA_SIGS):
            if os.path.isdir(d):
                n = 0
                for dp, dn, fn in os.walk(d):
                    dn.sort()
                    for f in sorted(fn):
                        add(os.path.join(dp, f))
                        n += 1
                    if n > 50000:
                        break
        _capa_ident_v = h.hexdigest()[:32]
    return _capa_ident_v


def _capa_cache_load():
    global _capa_cache
    if _capa_cache is not None:
        return
    _capa_cache = {}
    ident = _capa_ident()
    try:
        with open(os.path.join(GAME_ROOT, ".capa-cache"), encoding="utf-8", errors="replace") as f:
            text = f.read(8_000_000)
    except OSError:
        return
    for line in text.split("\n"):
        q = line.split("\t")
        if len(q) != 5 or q[1] != ident or q[2] not in ("ok", "timeout") or not re.fullmatch(r"[0-9a-f]{64}", q[0]) \
           or not re.fullmatch(r"[0-9]{1,7}", q[3]):
            continue
        try:
            rules = json.loads(q[4])
        except ValueError:
            continue
        if isinstance(rules, dict) and len(rules) < 5000 and all(isinstance(k, str) and isinstance(v, str) for k, v in rules.items()):
            _capa_cache[q[0]] = (q[2], int(q[3]), rules)


def _capa_count(rules):
    """capa gave a result for one file: count it, and the rules and namespaces seen."""
    capa_stats["ok"] += 1
    capa_stats["names"].update(rules.keys())
    for _r in rules.values():
        _ns = (((_r or {}).get("meta") or {}).get("namespace") or "other")
        capa_stats["ns"][_ns.split("/")[0]] += 1


def _analyse_locked(path, rel):
    with _lk:
        _analyse(path, rel)


def run_external_queue():
    """The start exe first, then other programs, smaller files before larger ones within each group. Bounded by
    PRESCAN_EXTERNAL_MAX files and PRESCAN_EXTERNAL_BUDGET seconds, not by PRESCAN_TIME_CAP (that is for the walk).
    Up to EXT_WORKERS files are analysed at the same time (the order they start in is still this priority order)."""
    global _par, _q_t0, _q_base
    ext_queue.sort()
    phase = "capa" if CAPA_BIN else "die"
    total = min(len(ext_queue), EXT_MAX)
    workers = max(1, min(EXT_WORKERS, len(ext_queue)))
    if workers > 1:
        _q_base, _q_t0, _par = ext_spent, time.monotonic(), True
    pending = set()
    done_n = 0

    def reap(block):
        nonlocal pending, done_n
        if not pending:
            return
        d, pending = wait(pending, return_when=FIRST_COMPLETED) if block else (set(), pending)
        for f in d:
            done_n += 1
            try:
                f.result()
            except Exception:           # one bad file must not stop the rest (the walk does the same)
                with _lk:
                    capa_stats["fail"] += 1
    pool = ThreadPoolExecutor(max_workers=workers) if workers > 1 else None
    # capa keeps its compiled rules in $XDG_CACHE_HOME, which in the jail is a fresh /tmp every launch. Started all at
    # once, every worker finds it empty and compiles the whole ruleset itself (about 3x the time of a warm start, and
    # one big copy of the rules in RAM each). So the first capa run goes alone and the others start from its cache.
    warm = not (pool and CAPA_BIN)
    try:
        for n, (_p, _sz, path, rel) in enumerate(ext_queue):
            while pool and (len(pending) >= workers or (pending and ext_runs + len(pending) >= EXT_MAX)):
                reap(True)
            with _lk:
                stop = ext_runs + len(pending) >= EXT_MAX or _ext_timeout() == 0
                total = max(n + 1, min(len(ext_queue), EXT_MAX + capa_stats["cached"]))   # cached answers cost no budget
                if stop:
                    capa_stats["unreached"] = len(ext_queue) - n
                limit = _ext_timeout(CAPA_TIMEOUT if CAPA_BIN else None)
            if stop:
                break
            _progress(phase, done_n, total, "%s (file %d of %d%s)" % (rel, n + 1, total,
                      ", %d at once" % workers if workers > 1 else ""), time.time(), limit)
            if pool:
                pending.add(pool.submit(_analyse_locked, path, rel))
                if not warm:
                    while pending:
                        reap(True)
                    warm = ext_runs > 0     # a file answered from the hash cache ran nothing: keep going one at a time
            else:
                _analyse_locked(path, rel)
                done_n += 1
        while pending:
            reap(True)
    finally:
        if pool:
            pool.shutdown(wait=True)
        _par = False
    if total:
        _progress(phase, total, total, "finished %d file(s)" % ext_runs)


def _analyse(path, rel):
    global ext_runs
    ran = False      # something was actually run (not answered from the cache): only that uses the per-launch budget
    seen = set()
    if CAPA_BIN:
        try:
            big = CAPA_MAX_MB > 0 and os.path.getsize(path) > CAPA_MAX_MB * 1048576
        except OSError:
            big = False
        limit = _ext_timeout(CAPA_TIMEOUT)
        if big:
            capa_stats["big"] += 1
            rules = {}
        elif limit == 0:
            rules = {}
        else:
            sha = hit = None
            if CAPA_CACHE_ON:
                try:
                    sha = _sha256(path)
                    _capa_cache_load()
                    hit = _capa_cache.get(sha)
                except OSError:
                    sha = hit = None
            if hit and hit[0] == "ok":
                rules = {k: {"meta": {"namespace": v}} for k, v in hit[2].items()}
                capa_stats["cached"] += 1
                _capa_count(rules)
            elif hit and hit[0] == "timeout" and hit[1] >= limit:
                capa_stats["cached"] += 1
                capa_stats["timeout"] += 1
                capa_stats["fail"] += 1
                rules = {}
                capa_stats["why"] = capa_stats["why"] or "it ran out of time on an earlier launch too, with a limit at least this long (remembered, not retried)"
            else:
                rules = _capa_run(path, limit, sha)
                ran = True
        for rule in rules.values():
            ns = (((rule or {}).get("meta") or {}).get("namespace") or "")
            for prefixes, kind in CAPA_KINDS:
                if ns.startswith(prefixes) and kind not in seen:
                    seen.add(kind)
                    add(kind, rel)
    if DIE_BIN:
        ran = _die(path, rel) or ran
    if ran:
        ext_runs += 1


def _ns_of(rule):
    ns = ((rule or {}).get("meta") or {}).get("namespace")
    return ns if isinstance(ns, str) else ""


def _capa_remember(sha, status, limit, rules):
    if len(capa_cache_new) < 200:
        capa_cache_new.append((sha, status, limit, rules))
    if _capa_cache is not None:
        _capa_cache[sha] = (status, limit, rules)


def _capa_run(path, limit, sha):
    """Run capa on one file for at most limit seconds; its rules ({} when it gave no result). A finished or timed-out
    run goes to the cache (a crash or empty output does not: that may be a one-off)."""
    rules = {}
    t_start = time.monotonic()
    try:
        cmd = [CAPA_BIN, "-q", "-j"]
        if os.path.isdir(CAPA_RULES):
            cmd += ["-r", CAPA_RULES]
        if os.path.isdir(CAPA_SIGS):
            cmd += ["-s", CAPA_SIGS]
        out, timed_out, why = _run_limited(cmd + CAPA_EXTRA + [path], limit)
        if timed_out:
            capa_stats["timeout"] += 1
            capa_stats["fail"] += 1
            capa_stats["why"] = capa_stats["why"] or ("last output before the cut-off: " + why if why else "")
            if sha:
                _capa_remember(sha, "timeout", limit, {})
        else:
            rules = (json.loads(out).get("rules") or {}) if out.strip() else {}
            if out.strip():
                _capa_count(rules)
                if sha:
                    _capa_remember(sha, "ok", 0, {k: _ns_of(r) for k, r in rules.items()})
            else:
                capa_stats["fail"] += 1
                capa_stats["why"] = capa_stats["why"] or ("capa said: " + why if why else "capa printed nothing")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        rules = {}
        capa_stats["fail"] += 1
    _spend(time.monotonic() - t_start)
    return rules


def _die(path, rel):
    """Detect It Easy on one file; True when it was actually run."""
    limit = _ext_timeout()
    out = ""
    if limit:
        t_start = time.monotonic()
        try:
            out, _t, _w = _run_limited([DIE_BIN, path], limit)
        except (OSError, subprocess.SubprocessError):
            out = ""
        _spend(time.monotonic() - t_start)
    if DIE_PACKED.search(out):
        add("die_packed", rel)
    return bool(limit)


def main():
    args = sys.argv[1:]
    if not args:
        print("usage: wq-prescan.py <game-dir> [--start <relative exe>]", file=sys.stderr)
        return 2
    gamedir = args[0]
    start = args[args.index("--start") + 1] if "--start" in args and args.index("--start") + 1 < len(args) else ""
    global GAME_ROOT
    GAME_ROOT = gamedir
    root = os.path.join(gamedir, "game")
    if not os.path.isdir(root):
        print("no game/ folder in %s" % gamedir, file=sys.stderr)
        return 2
    try:
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    skipped_files = 0
    _progress("static", 0, 0, "reading the files in game/")
    t0 = time.monotonic()
    global DEADLINE
    DEADLINE = t0 + TIME_CAP
    ind.reset_budget()
    timed_out = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if time.monotonic() - t0 > TIME_CAP:
            timed_out = True
            break
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fn)[1].lower()
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            if DOUBLE_EXT.search(fn):
                add("double_ext", rel)
            if HIDDEN_NAME.search(rel):
                add("odd_name", rel)
            if ext in SCRIPTLIKE_EXT:
                add("scriptlike", rel)
            is_start = start and rel == start
            stem = os.path.splitext(fn)[0]
            if ext in ind.SCRIPT_EXT or ext in PE_EXT or st.st_mode & 0o111:
                if MAL_NAME.search(stem):
                    add("mal_name", rel)
                elif NAME_WEAK.search(stem):
                    add("mal_name_weak", rel)
            if ext == ".sh" or (is_start and ext not in PE_EXT):
                check_script(path, rel)
            if ext in ind.SCRIPT_EXT and st.st_size <= (8 << 20):
                check_strings(path, rel, st.st_size)
            if ext not in PE_EXT and ext not in ASSET_EXT and st.st_size >= 4 and not is_start:
                try:
                    with open(path, "rb") as f:
                        magic = f.read(4)
                    is_elf = magic == b"\x7fELF"
                    is_shebang = magic[:2] == b"#!"
                    is_text = ext in ind.TEXT_EXT or (ext == "" and not is_elf and st.st_size <= ind.TEXT_MAX_BYTES and _looks_text(path))
                    if is_elf:
                        if not ELF_SKIP.match(fn):
                            check_strings(path, rel, st.st_size)
                            run_external(path, rel, 1 if st.st_mode & 0o111 else 2)
                    elif (is_text or is_shebang or ext in ind.SCRIPT_EXT) and st.st_size <= ind.TEXT_MAX_BYTES:
                        if (is_shebang or ext in ind.SCRIPT_EXT) and ext != ".sh":
                            check_script(path, rel)
                        if ext not in ind.SCRIPT_EXT:
                            check_strings(path, rel, st.st_size)
                except (OSError, ValueError):
                    pass
            try:
                if ext in PE_EXT or is_start:
                    info = parse_pe(path, st.st_size)
                    if info:
                        _flagged = check_pe(rel, info)
                        check_strings(path, rel, st.st_size, want_embedded=True)
                        run_external(path, rel, capa_prio(rel, info, is_start, ext, _flagged))
                elif ext in DATA_EXT and st.st_size >= 4:
                    with open(path, "rb") as f:
                        magic = f.read(4)
                    if magic[:2] == b"MZ" or magic == b"\x7fELF":
                        add("disguised", rel)
                elif st.st_mode & 0o111 and st.st_size >= 4:
                    with open(path, "rb") as f:
                        blob = f.read(4096)
                    if blob[:4] == b"\x7fELF" and b"UPX!" in blob:
                        add("packer_upx", rel)
            except (OSError, struct.error, ValueError):
                continue
            except Exception:
                skipped_files += 1
                continue

    run_string_jobs()
    run_external_queue()

    # --- YARA Log Scanner ---
    check_yara_logs(gamedir)

    # --- ATT&CK T1059.004: Cumulative shell abuse detection ---
    chain_score = 0
    chain_reasons = []
    if "shell_net" in findings:
        chain_score += 2
        chain_reasons.append("network")
    if "shell_persist" in findings or "ind_linux_persist" in findings:
        chain_score += 2
        chain_reasons.append("persistence")
    if "ind_linux_dropper" in findings or "script_decode_exec" in findings:
        chain_score += 1
        chain_reasons.append("dropper")
    if chain_score >= 3:
        add("attack_chain_t1059", "cumulative shell abuse: " + "+".join(chain_reasons))
    # -----------------------------------------------------------

    msgs = {
        "double_ext": "file posing as a document or image: %s",
        "odd_name": "file name uses hidden or direction-changing characters (a way to fake an extension): %s",
        "inject": "imports for injecting code into other processes: %s",
        "dropper": "imports to download a file and run it: %s",
        "shell_net": "script pipes a download into a shell or opens a raw network socket: %s",
        "packed_entropy": "executable code looks packed or encrypted: %s",
        "packer_protect": "protected with a commercial packer/virtualiser: %s",
        "disguised": "program stored under a document/image/data file name: %s",
        "scriptlike": "screensaver/HTA/VBS-type file: %s",
        "shell_persist": "script touches startup files, cron, ssh keys or system accounts: %s",
        "packer_upx": "UPX-packed: %s",
        "capa_persist": "capa: startup/persistence behaviour in: %s",
        "capa_keylog": "capa: keylogging behaviour in: %s",
        "capa_cred": "capa: browser/password/credential theft behaviour in: %s",
        "capa_destroy": "capa: disk-wipe or system-recovery-destroying behaviour in: %s",
        "capa_c2": "capa: command-and-control communication behaviour in: %s",
        "capa_inject": "capa: process-injection behaviour in: %s",
        "capa_exec": "capa: process-spawning behaviour in: %s",
        "capa_write": "capa: file-system-write behaviour in: %s",
        "capa_net": "capa: network-socket behaviour in: %s",
        "big_blob": "large block of encrypted or compressed data appended to the program (a way to hide a payload): %s",
        "dotnet_framework": ".NET Framework program: Wine's built-in Mono may not run it (a crash like 'Invalid IL code' means that; real .NET needs winetricks dotnet48 in a throwaway prefix): %s (informational)",
        "dotnet_protected": ".NET program with encrypted/compressed code, likely obfuscated or packed (try de4dot, then ILSpy, instead of running it): %s (informational)",
        "pe_wx_section": "program has a section that is both writable and executable (self-modifying or unpacking code): %s",
        "pe_unpack_stub": "program has code space that is empty on disk and filled in at run time (an unpacking stub): %s",
        "pe_odd_entry": "program starts running in an unusual place (typical of packers and loaders): %s",
        "pe_thin_imports": "program imports almost nothing except what is needed to load more code (typical of a packed or encrypted payload): %s",
        "pe_embedded": "another Windows program is stored inside this one (a way to carry a payload; some installers do this too): %s",
        "ind_c2_service": "references a web service often used to receive stolen data or give orders to malware (webhook, bot API, paste site, tunnel, .onion): %s",
        "ind_stealer": "mentions several places where browsers, wallets, chat apps or Steam keep logins (credential-stealer pattern): %s",
        "ind_ransom": "contains ransomware wording or commands that delete backups and shadow copies: %s",
        "ind_lolbin": "contains a command that downloads, hides or runs code through a built-in Windows tool, or switches off Defender: %s",
        "ind_persist": "contains a way to start itself at login (Run key, scheduled task, Startup folder, UAC bypass): %s",
        "ind_anti_analysis": "checks whether it is being watched (virtual machine, sandbox, Wine, analysis tools): %s (informational: the run may not show its real behaviour)",
        "ind_payload_desc": "says in plain words that it is an attack tool (reverse shell, meterpreter, mimikatz, miner pool, 'this payload ...'): %s",
        "ind_revshell": "contains the code of a reverse or bind shell (bash /dev/tcp, nc -e, mkfifo, socat exec, python/perl/php/ruby/node socket + shell): %s",
        "ind_linux_dropper": "downloads or decodes code and runs it (curl|sh, base64 -d|sh, exec(b64decode()), memfd exec, chmod +x in /tmp): %s",
        "ind_linux_persist": "writes itself into crontab, shell startup files, authorized_keys, ld.so.preload, autostart or a systemd user unit: %s",
        "script_decode_exec": "script decodes data and runs it (exec/eval of base64, marshal or zlib output): %s",
        "fork_bomb": "script contains a fork bomb or an endless process-spawning loop: %s",
        "mal_name": "file named like an attack tool (reverse shell, keylogger, backdoor, stealer, ransomware ...): %s",
        "mal_name_weak": "script or program named like an attack stage (payload, exploit, dropper, beacon, spawner ...): %s (informational)",
        "ind_rat_words": "contains words typical of a remote-access tool or botnet builder (several of keylogger, reverse shell, hvnc, ddos, stealer ...): %s",
        "die_packed": "Detect It Easy: packer or protector identified in: %s (informational)",
        "yara_vmdetect": "YARA flagged anti-analysis/VM detection behavior (e.g., MAC OUI, timing checks): %s",
        "yara_encrypted": "YARA flagged encrypted/obfuscated payloads (e.g., base64, XOR): %s",
        "yara_ransomware": "YARA flagged ransomware behavior (e.g., shadow copy deletion, file encryption): %s",
        "attack_chain_t1059": "cumulative ATT&CK T1059.004 pattern (shell execution chained with network/persistence/dropper behavior): %s",
    }
    for kind, ex in findings.items():
        more = counts[kind] - len(ex)
        listing = ", ".join(ex) + (" (+%d more)" % more if more > 0 else "")
        print("FINDING\t%s\t%d\t%s" % (kind, POINTS[kind], msgs[kind] % listing))
    if skipped_files:
        print("INFO\t%d file(s) could not be analysed (the checker hit an unexpected error); they were skipped" % skipped_files)
    if timed_out:
        print("FINDING\ttime_cap\t0\tstopped after %ds, the rest of the folder was not checked" % TIME_CAP)
    if CAPA_BIN:
        if capa_stats["ok"] + capa_stats["fail"] + capa_stats["big"] == 0:
            print("INFO\tcapa: installed, no Windows executable in game/ to analyse")
        else:
            msg = "capa: analysed %d PE file(s)%s, %d behaviour rule(s) matched" % (
                capa_stats["ok"], " (%d of them answered from the hash cache, no re-run)" % capa_stats["cached"] if capa_stats["cached"] else "",
                len(capa_stats["names"]))
            if capa_stats["ns"]:
                msg += " (%s)" % ", ".join("%s %d" % kv for kv in capa_stats["ns"].most_common(6))
            if capa_stats["fail"]:
                msg += ". capa gave NO result for %d file(s)" % capa_stats["fail"]
                if capa_stats["timeout"]:
                    msg += " (%d of them ran out of time: %gs per file, %gs in all; raise 'capa time limit' in wq-ui (CAPA_TIMEOUT) / PRESCAN_EXTERNAL_BUDGET, or untick 'capa behaviour scan')" % (capa_stats["timeout"], CAPA_TIMEOUT, EXT_BUDGET)
                if capa_stats["why"]:
                    msg += " [%s]" % capa_stats["why"]
                msg += ": run ./wq-scan-probe.sh to see where capa stalls"
            if capa_stats["unreached"]:
                msg += ". %d more program(s) were NOT analysed because the limit of %d files / %gs in all was reached (PRESCAN_EXTERNAL_MAX / PRESCAN_EXTERNAL_BUDGET); the start exe and .exe files go first" % (capa_stats["unreached"], EXT_MAX, EXT_BUDGET)
            if capa_stats["big"]:
                msg += ". %d file(s) over %gMB were not given to capa ('capa max file size' in wq-ui, CAPA_MAX_MB)" % (capa_stats["big"], CAPA_MAX_MB)
            print("INFO\t" + msg)
    for _sha, _st, _lim, _rl in capa_cache_new:    # wq-prescan.sh validates these and appends them to <game>/.capa-cache
        print("CAPACACHE\t%s\t%s\t%s %d %s" % (_sha, _capa_ident(), _st, _lim, json.dumps(_rl, separators=(",", ":"), sort_keys=True)))
    print("SCORE\t%d\t%s" % (sum(POINTS[k] for k in findings), ",".join(sorted(findings))))
    return 0


if __name__ == "__main__":
    try:
        _rc = main()
    except SystemExit:
        raise
    except BaseException as _e:
        try:
            print("ERROR\t%s" % _safe(type(_e).__name__))
            sys.stdout.flush()
        except Exception:
            pass
        sys.exit(3)
    sys.exit(_rc)
