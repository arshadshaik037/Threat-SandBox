"""Map EMBER2024 records and locally parsed PE files into the same feature order.

The model uses this project's feature layout. The upstream record format and
dataset are documented by Joyce et al. (2025), https://arxiv.org/abs/2506.05074.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import math
import re
from typing import Any

import numpy as np
import pefile

# Fixed sorted list of EMBER2024 strings.string_counts keys (74 features)
STRING_COUNT_KEYS: tuple[str, ...] = (
    ".click(",
    "/EmbeddedFile",
    "/FlateDecode",
    "/URI",
    "/bin/",
    "/dev/",
    "/proc/",
    "/tmp/",
    "/usr/",
    "<script",
    "Invoke-Expression",
    "base64",
    "btc_wallet",
    "cache",
    "certificate",
    "clipboard",
    "command",
    "connect",
    "cookie",
    "create",
    "crypt",
    "debug",
    "decode",
    "delete",
    "desktop",
    "directory",
    "disk",
    "dos_msg",
    "download",
    "email_addr",
    "encode",
    "enum",
    "environment",
    "exit",
    "file",
    "file_path",
    "ftp",
    "get",
    "hidden",
    "hostname",
    "html",
    "http",
    "http://",
    "https://",
    "install",
    "internet",
    "ipv4_addr",
    "ipv6_addr",
    "javascript",
    "keyboard",
    "mac_addr",
    "memory",
    "module",
    "mutex",
    "onlick",
    "password",
    "post",
    "powershell",
    "privilege",
    "process",
    "registry_key",
    "remote",
    "resource",
    "security",
    "service",
    "shell",
    "snapshot",
    "system",
    "thread",
    "token",
    "url",
    "useragent",
    "wallet",
    "window",
)

# Regex patterns matching EMBER2024 string_counts keys against extracted ASCII strings
_STRING_COUNT_PATTERNS: dict[str, re.Pattern[bytes]] = {
    ".click(": re.compile(rb"\.click\(", re.I),
    "/EmbeddedFile": re.compile(rb"/EmbeddedFile"),
    "/FlateDecode": re.compile(rb"/FlateDecode"),
    "/URI": re.compile(rb"/URI"),
    "/bin/": re.compile(rb"/bin/"),
    "/dev/": re.compile(rb"/dev/"),
    "/proc/": re.compile(rb"/proc/"),
    "/tmp/": re.compile(rb"/tmp/"),
    "/usr/": re.compile(rb"/usr/"),
    "<script": re.compile(rb"<script", re.I),
    "Invoke-Expression": re.compile(rb"Invoke-Expression", re.I),
    "base64": re.compile(rb"base64", re.I),
    "btc_wallet": re.compile(rb"\b(?:bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,39}\b"),
    "cache": re.compile(rb"cache", re.I),
    "certificate": re.compile(rb"certificate", re.I),
    "clipboard": re.compile(rb"clipboard", re.I),
    "command": re.compile(rb"command", re.I),
    "connect": re.compile(rb"connect", re.I),
    "cookie": re.compile(rb"cookie", re.I),
    "create": re.compile(rb"create", re.I),
    "crypt": re.compile(rb"crypt", re.I),
    "debug": re.compile(rb"debug", re.I),
    "decode": re.compile(rb"decode", re.I),
    "delete": re.compile(rb"delete", re.I),
    "desktop": re.compile(rb"desktop", re.I),
    "directory": re.compile(rb"directory", re.I),
    "disk": re.compile(rb"disk", re.I),
    "dos_msg": re.compile(rb"This program cannot be run in DOS mode", re.I),
    "download": re.compile(rb"download", re.I),
    "email_addr": re.compile(rb"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "encode": re.compile(rb"encode", re.I),
    "enum": re.compile(rb"enum", re.I),
    "environment": re.compile(rb"environment", re.I),
    "exit": re.compile(rb"exit", re.I),
    "file": re.compile(rb"file", re.I),
    "file_path": re.compile(rb"[a-zA-Z]:\\(?:[^\\\r\n/:*?\"<>|]+\\)*[^\\\r\n/:*?\"<>|]*"),
    "ftp": re.compile(rb"ftp://", re.I),
    "get": re.compile(rb"get", re.I),
    "hidden": re.compile(rb"hidden", re.I),
    "hostname": re.compile(rb"hostname", re.I),
    "html": re.compile(rb"html", re.I),
    "http": re.compile(rb"http", re.I),
    "http://": re.compile(rb"http://", re.I),
    "https://": re.compile(rb"https://", re.I),
    "install": re.compile(rb"install", re.I),
    "internet": re.compile(rb"internet", re.I),
    "ipv4_addr": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ipv6_addr": re.compile(rb"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"),
    "javascript": re.compile(rb"javascript", re.I),
    "keyboard": re.compile(rb"keyboard", re.I),
    "mac_addr": re.compile(rb"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"),
    "memory": re.compile(rb"memory", re.I),
    "module": re.compile(rb"module", re.I),
    "mutex": re.compile(rb"mutex", re.I),
    "onlick": re.compile(rb"oncl?ick", re.I),
    "password": re.compile(rb"password", re.I),
    "post": re.compile(rb"post", re.I),
    "powershell": re.compile(rb"powershell", re.I),
    "privilege": re.compile(rb"privilege", re.I),
    "process": re.compile(rb"process", re.I),
    "registry_key": re.compile(rb"(?:HKEY_|HKLM\\|HKCU\\|HKCR\\|Software\\Microsoft)", re.I),
    "remote": re.compile(rb"remote", re.I),
    "resource": re.compile(rb"resource", re.I),
    "security": re.compile(rb"security", re.I),
    "service": re.compile(rb"service", re.I),
    "shell": re.compile(rb"shell", re.I),
    "snapshot": re.compile(rb"snapshot", re.I),
    "system": re.compile(rb"system", re.I),
    "thread": re.compile(rb"thread", re.I),
    "token": re.compile(rb"token", re.I),
    "url": re.compile(rb"url", re.I),
    "useragent": re.compile(rb"user-?agent", re.I),
    "wallet": re.compile(rb"wallet", re.I),
    "window": re.compile(rb"window", re.I),
}

COFF_CHAR_FLAGS: tuple[str, ...] = (
    "32BIT_MACHINE",
    "DEBUG_STRIPPED",
    "DLL",
    "EXECUTABLE_IMAGE",
    "LARGE_ADDRESS_AWARE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "NET_RUN_FROM_SWAP",
    "RELOCS_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "AGGRESIVE_WS_TRIM",
    "BYTES_REVERSED_LO",
)

DLL_CHAR_FLAGS: tuple[str, ...] = (
    "APPCONTAINER",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "GUARD_CF",
    "HIGH_ENTROPY_VA",
    "NO_BIND",
    "NO_SEH",
    "NX_COMPAT",
    "TERMINAL_SERVER_AWARE",
    "WDM_DRIVER",
    "NO_ISOLATION",
)

SUBSYSTEM_NAMES: tuple[str, ...] = (
    "IMAGE_SUBSYSTEM_WINDOWS_GUI",
    "IMAGE_SUBSYSTEM_WINDOWS_CUI",
    "IMAGE_SUBSYSTEM_NATIVE",
    "IMAGE_SUBSYSTEM_EFI_APPLICATION",
    "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER",
    "IMAGE_SUBSYSTEM_UNKNOWN",
)

SECTION_PROP_FLAGS: tuple[str, ...] = (
    "CNT_CODE",
    "CNT_INITIALIZED_DATA",
    "CNT_UNINITIALIZED_DATA",
    "MEM_EXECUTE",
    "MEM_READ",
    "MEM_WRITE",
    "MEM_DISCARDABLE",
    "MEM_SHARED",
    "MEM_NOT_PAGED",
    "ALIGN_1BYTES",
    "ALIGN_4BYTES",
    "ALIGN_16BYTES",
)

DATA_DIRECTORY_NAMES: tuple[str, ...] = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
)

DOS_FIELDS: tuple[str, ...] = (
    "e_magic",
    "e_cblp",
    "e_cp",
    "e_crlc",
    "e_cparhdr",
    "e_minalloc",
    "e_maxalloc",
    "e_ss",
    "e_sp",
    "e_csum",
    "e_ip",
    "e_cs",
    "e_lfarlc",
    "e_ovno",
    "e_oemid",
    "e_oeminfo",
    "e_lfanew",
)

OPTIONAL_NUMERIC_FIELDS: tuple[str, ...] = (
    "magic",
    "major_image_version",
    "minor_image_version",
    "major_linker_version",
    "minor_linker_version",
    "major_operating_system_version",
    "minor_operating_system_version",
    "major_subsystem_version",
    "minor_subsystem_version",
    "sizeof_code",
    "sizeof_headers",
    "sizeof_image",
    "sizeof_initialized_data",
    "sizeof_uninitialized_data",
    "sizeof_stack_reserve",
    "sizeof_stack_commit",
    "sizeof_heap_reserve",
    "sizeof_heap_commit",
    "address_of_entrypoint",
    "base_of_code",
    "base_of_data",
    "image_base",
    "section_alignment",
    "checksum",
    "number_of_rvas_and_sizes",
)

HIGH_SIGNAL_APIS: frozenset[str] = frozenset({
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "virtualprotectex",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "createremotethreadex",
    "ntcreatethreadex",
    "queueuserapc",
    "setthreadcontext",
    "getthreadcontext",
    "openprocess",
    "loadlibrarya",
    "loadlibraryw",
    "loadlibraryexa",
    "loadlibraryexw",
    "getprocaddress",
    "shellexecutea",
    "shellexecutew",
    "shellexecuteexa",
    "shellexecuteexw",
    "winexec",
    "createprocessa",
    "createprocessw",
    "createprocessinternalw",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "internetopena",
    "internetopenw",
    "internetopenurla",
    "internetopenurlw",
    "httpsendrequesta",
    "httpsendrequestw",
    "wsastartup",
    "connect",
    "cryptencrypt",
    "cryptdecrypt",
    "cryptacquirecontexta",
    "cryptacquirecontextw",
    "regsetvalueexa",
    "regsetvalueexw",
    "regcreatekeyexa",
    "regcreatekeyexw",
    "createservicea",
    "createservicew",
    "startservicea",
    "startservicew",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "adjusttokenprivileges",
    "lookupprivilegevaluea",
    "lookupprivilegevaluew",
    "setwindowshookexa",
    "setwindowshookexw",
    "getasynckeystate",
})

_SEC_HASH_DIM = 32
_IMP_DLL_HASH_DIM = 32
_IMP_API_HASH_DIM = 96
_EXP_HASH_DIM = 16

FEATURE_DIM = (
    256  # byte histogram
    + 256  # byte entropy histogram
    + 4  # strings summary (numstrings, avlength, printables, entropy)
    + 96  # printabledist
    + len(STRING_COUNT_KEYS)  # 74 string counts
    + 7  # general (size, entropy, is_pe, start_bytes[4])
    + 5  # coff numeric
    + 3  # coff machine one-hot (AMD64, I386, OTHER)
    + len(COFF_CHAR_FLAGS)  # 12
    + len(OPTIONAL_NUMERIC_FIELDS)  # 25
    + len(SUBSYSTEM_NAMES) + 1  # 7
    + len(DLL_CHAR_FLAGS)  # 11
    + len(DOS_FIELDS)  # 17
    + 16  # section summary
    + _SEC_HASH_DIM  # 32
    + len(SECTION_PROP_FLAGS)  # 12
    + 3  # overlay
    + 3  # imports summary (num_dlls, num_funcs, suspicious_apis)
    + _IMP_DLL_HASH_DIM  # 32
    + _IMP_API_HASH_DIM  # 96
    + 1 + _EXP_HASH_DIM  # exports count + hashed
    + 2 + len(DATA_DIRECTORY_NAMES) * 2  # 34 datadirectories
    + 4  # authenticode / warnings / richheader
)

_COFF_CHAR_IDX = {name: i for i, name in enumerate(COFF_CHAR_FLAGS)}
_DLL_CHAR_IDX = {name: i for i, name in enumerate(DLL_CHAR_FLAGS)}
_SUBSYS_IDX = {name: i for i, name in enumerate(SUBSYSTEM_NAMES)}
_SEC_PROP_IDX = {name: i for i, name in enumerate(SECTION_PROP_FLAGS)}
_DD_IDX = {name: i for i, name in enumerate(DATA_DIRECTORY_NAMES)}

_PRINTABLE_REGEX = re.compile(rb"[\x20-\x7f]{5,}")


@lru_cache(maxsize=32768)
def _cached_bucket_sign(token: str, dim: int) -> tuple[int, float]:
    """Deterministic signed feature hashing (independent of PYTHONHASHSEED)."""
    digest = hashlib.blake2b(token.encode("utf-8", errors="ignore"), digest_size=8).digest()
    val = int.from_bytes(digest, "little", signed=False)
    bucket = (val >> 1) % dim
    sign = 1.0 if (val & 1) else -1.0
    return bucket, sign


def _hash_into_bucket(vec: np.ndarray, offset: int, dim: int, token: str, weight: float = 1.0) -> None:
    """Accumulate deterministic signed feature hash into vec[offset:offset+dim]."""
    bucket, sign = _cached_bucket_sign(token, dim)
    vec[offset + bucket] += sign * weight


def _shannon_entropy_bytes(data: bytes) -> float:
    """Compute Shannon entropy (0..8 bits/byte) for raw bytes."""
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0].astype(np.float64) / len(arr)
    return float(-np.sum(probs * np.log2(probs)))


def _compute_byte_entropy_histogram(arr: np.ndarray) -> np.ndarray:
    """Compute EMBER-compatible 256-bin byte-entropy joint histogram."""
    output = np.zeros((16, 16), dtype=np.float32)
    n = len(arr)
    if n == 0:
        return output.ravel()

    window = 2048
    step = 1024
    coarse = arr >> 4

    if n < window:
        c = np.bincount(coarse, minlength=16)
        probs = c[c > 0].astype(np.float64) / n
        h_val = float(-np.sum(probs * np.log2(probs))) * 4.0
        h_bin = min(int(h_val), 15)
        output[h_bin] += c.astype(np.float32)
    else:
        for start in range(0, n - window + 1, step):
            block = coarse[start : start + window]
            c = np.bincount(block, minlength=16)
            probs = c[c > 0].astype(np.float64) / window
            h_val = float(-np.sum(probs * np.log2(probs))) * 4.0
            h_bin = min(int(h_val), 15)
            output[h_bin] += c.astype(np.float32)

    flat = output.ravel()
    total = float(flat.sum())
    if total > 0.0:
        flat /= total
    return flat


def _extract_strings_dict(raw_bytes: bytes) -> dict[str, Any]:
    """Extract EMBER2024-compatible strings dictionary from raw file bytes."""
    matches = _PRINTABLE_REGEX.findall(raw_bytes)
    numstrings = len(matches)
    if numstrings == 0:
        return {
            "numstrings": 0,
            "avlength": 0.0,
            "printabledist": [0] * 96,
            "printables": 0,
            "entropy": 0.0,
            "string_counts": {},
        }

    joined = b"\n".join(matches)
    # Count printable bytes excluding the join newlines
    raw_concat = b"".join(matches)
    arr = np.frombuffer(raw_concat, dtype=np.uint8)
    printables = int(len(arr))
    avlength = float(printables) / float(numstrings)

    shifted = arr.astype(np.int32) - 0x20
    valid = shifted[(shifted >= 0) & (shifted < 96)]
    pdist = np.bincount(valid, minlength=96)
    probs = pdist[pdist > 0].astype(np.float64) / max(float(pdist.sum()), 1.0)
    str_entropy = float(-np.sum(probs * np.log2(probs))) if probs.size else 0.0

    string_counts: dict[str, int] = {}
    for key, pat in _STRING_COUNT_PATTERNS.items():
        cnt = len(pat.findall(joined))
        if cnt > 0:
            string_counts[key] = cnt

    return {
        "numstrings": numstrings,
        "avlength": avlength,
        "printabledist": pdist.tolist(),
        "printables": printables,
        "entropy": str_entropy,
        "string_counts": string_counts,
    }


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None:
        return default
    try:
        f = float(val)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError):
        return default


def vectorize_ember_record(rec: dict[str, Any]) -> np.ndarray:
    """Convert an EMBER2024 JSON record (or live-extracted dict) into float32 vector."""
    vec = np.zeros(FEATURE_DIM, dtype=np.float32)
    idx = 0

    # 1. Byte histogram (256)
    hist = rec.get("histogram")
    if hist and len(hist) == 256:
        arr = np.asarray(hist, dtype=np.float32)
        s = float(arr.sum())
        if s > 0.0:
            arr /= s
        vec[idx : idx + 256] = arr
    idx += 256

    # 2. Byte entropy histogram (256)
    be = rec.get("byteentropy")
    if be and len(be) == 256:
        arr = np.asarray(be, dtype=np.float32)
        s = float(arr.sum())
        if s > 0.0:
            arr /= s
        vec[idx : idx + 256] = arr
    idx += 256

    # 3. Strings (4 + 96 + 74 = 174)
    strings = rec.get("strings") or {}
    vec[idx] = _safe_float(strings.get("numstrings"))
    vec[idx + 1] = _safe_float(strings.get("avlength"))
    vec[idx + 2] = _safe_float(strings.get("printables"))
    vec[idx + 3] = _safe_float(strings.get("entropy"))
    idx += 4

    pdist = strings.get("printabledist")
    if pdist and len(pdist) == 96:
        arr = np.asarray(pdist, dtype=np.float32)
        s = float(arr.sum())
        if s > 0.0:
            arr /= s
        vec[idx : idx + 96] = arr
    idx += 96

    sc = strings.get("string_counts") or {}
    for offset, key in enumerate(STRING_COUNT_KEYS):
        if key in sc:
            vec[idx + offset] = _safe_float(sc[key])
    idx += len(STRING_COUNT_KEYS)

    # 4. General (7)
    gen = rec.get("general") or {}
    vec[idx] = _safe_float(gen.get("size"))
    vec[idx + 1] = _safe_float(gen.get("entropy"))
    vec[idx + 2] = _safe_float(gen.get("is_pe"))
    start_bytes = gen.get("start_bytes") or []
    for sb_i in range(min(4, len(start_bytes))):
        vec[idx + 3 + sb_i] = _safe_float(start_bytes[sb_i])
    idx += 7

    # 5. Header (5 + 3 + 12 + 25 + 7 + 11 + 17 = 80)
    header = rec.get("header") or {}
    coff = header.get("coff") or {}
    vec[idx] = _safe_float(coff.get("timestamp"))
    vec[idx + 1] = _safe_float(coff.get("number_of_sections"))
    vec[idx + 2] = _safe_float(coff.get("number_of_symbols"))
    vec[idx + 3] = _safe_float(coff.get("sizeof_optional_header"))
    vec[idx + 4] = _safe_float(coff.get("pointer_to_symbol_table"))
    idx += 5

    machine = str(coff.get("machine") or "")
    if machine == "IMAGE_FILE_MACHINE_AMD64":
        vec[idx] = 1.0
    elif machine == "IMAGE_FILE_MACHINE_I386":
        vec[idx + 1] = 1.0
    elif machine:
        vec[idx + 2] = 1.0
    idx += 3

    for ch in coff.get("characteristics") or ():
        pos = _COFF_CHAR_IDX.get(ch)
        if pos is not None:
            vec[idx + pos] = 1.0
    idx += len(COFF_CHAR_FLAGS)

    opt = header.get("optional") or {}
    for pos, field in enumerate(OPTIONAL_NUMERIC_FIELDS):
        vec[idx + pos] = _safe_float(opt.get(field))
    idx += len(OPTIONAL_NUMERIC_FIELDS)

    subsys = str(opt.get("subsystem") or "")
    sub_pos = _SUBSYS_IDX.get(subsys)
    if sub_pos is not None:
        vec[idx + sub_pos] = 1.0
    elif subsys:
        vec[idx + len(SUBSYSTEM_NAMES)] = 1.0
    idx += len(SUBSYSTEM_NAMES) + 1

    for dc in opt.get("dll_characteristics") or ():
        pos = _DLL_CHAR_IDX.get(dc)
        if pos is not None:
            vec[idx + pos] = 1.0
    idx += len(DLL_CHAR_FLAGS)

    dos = header.get("dos") or {}
    for pos, field in enumerate(DOS_FIELDS):
        vec[idx + pos] = _safe_float(dos.get(field))
    idx += len(DOS_FIELDS)

    # 6. Section (16 + 32 + 12 + 3 = 63)
    sec_info = rec.get("section") or {}
    sections = sec_info.get("sections") or []
    entry_name = sec_info.get("entry") or ""

    num_sec = len(sections)
    vec[idx] = float(num_sec)
    if num_sec > 0:
        entropies = []
        size_ratios = []
        vsize_ratios = []
        zero_sz = 0
        empty_nm = 0
        num_rx = 0
        num_w = 0
        num_wx = 0

        sec_hash_offset = idx + 16
        sec_prop_offset = sec_hash_offset + _SEC_HASH_DIM

        for s in sections:
            sname = str(s.get("name") or "")
            if not sname:
                empty_nm += 1
            else:
                _hash_into_bucket(vec, sec_hash_offset, _SEC_HASH_DIM, sname.lower())

            sz = _safe_float(s.get("size"))
            if sz == 0.0:
                zero_sz += 1

            ent = _safe_float(s.get("entropy"))
            sr = _safe_float(s.get("size_ratio"))
            vsr = _safe_float(s.get("vsize_ratio"))
            entropies.append(ent)
            size_ratios.append(sr)
            vsize_ratios.append(vsr)

            props = set(s.get("props") or ())
            if "MEM_READ" in props and "MEM_EXECUTE" in props:
                num_rx += 1
            if "MEM_WRITE" in props:
                num_w += 1
                if "MEM_EXECUTE" in props:
                    num_wx += 1

            for p in props:
                p_idx = _SEC_PROP_IDX.get(p)
                if p_idx is not None:
                    vec[sec_prop_offset + p_idx] += 1.0

            if entry_name and sname == entry_name:
                vec[idx + 13] = ent
                vec[idx + 14] = sr
                vec[idx + 15] = vsr

        vec[idx + 1] = float(zero_sz)
        vec[idx + 2] = float(empty_nm)
        vec[idx + 3] = float(num_rx)
        vec[idx + 4] = float(num_w)
        vec[idx + 5] = float(num_wx)
        vec[idx + 6] = float(sum(entropies) / num_sec)
        vec[idx + 7] = float(max(entropies))
        vec[idx + 8] = float(min(entropies))
        vec[idx + 9] = float(sum(size_ratios) / num_sec)
        vec[idx + 10] = float(max(size_ratios))
        vec[idx + 11] = float(sum(vsize_ratios) / num_sec)
        vec[idx + 12] = float(max(vsize_ratios))

    idx += 16 + _SEC_HASH_DIM + len(SECTION_PROP_FLAGS)

    overlay = sec_info.get("overlay") or {}
    vec[idx] = _safe_float(overlay.get("size"))
    vec[idx + 1] = _safe_float(overlay.get("size_ratio"))
    vec[idx + 2] = _safe_float(overlay.get("entropy"))
    idx += 3

    # 7. Imports (3 + 32 + 96 = 131)
    imports = rec.get("imports") or {}
    num_dlls = len(imports)
    num_funcs = 0
    suspicious_apis = 0
    dll_hash_off = idx + 3
    api_hash_off = dll_hash_off + _IMP_DLL_HASH_DIM

    for dll, funcs in imports.items():
        dll_low = str(dll).lower()
        _hash_into_bucket(vec, dll_hash_off, _IMP_DLL_HASH_DIM, dll_low)
        if isinstance(funcs, list):
            num_funcs += len(funcs)
            for fn in funcs:
                fn_str = str(fn)
                _hash_into_bucket(vec, api_hash_off, _IMP_API_HASH_DIM, f"{dll_low}:{fn_str}")
                if fn_str.lower() in HIGH_SIGNAL_APIS:
                    suspicious_apis += 1

    vec[idx] = float(num_dlls)
    vec[idx + 1] = float(num_funcs)
    vec[idx + 2] = float(suspicious_apis)
    idx += 3 + _IMP_DLL_HASH_DIM + _IMP_API_HASH_DIM

    # 8. Exports (1 + 16 = 17)
    exports = rec.get("exports") or []
    vec[idx] = float(len(exports))
    for exp_name in exports:
        _hash_into_bucket(vec, idx + 1, _EXP_HASH_DIM, str(exp_name))
    idx += 1 + _EXP_HASH_DIM

    # 9. Data directories (2 + 32 = 34)
    dds = rec.get("datadirectories") or []
    dd_meta_off = idx
    dd_val_off = idx + 2
    for d in dds:
        if not isinstance(d, dict):
            continue
        if "has_relocs" in d or "has_dynamic_relocs" in d:
            vec[dd_meta_off] = _safe_float(d.get("has_relocs"))
            vec[dd_meta_off + 1] = _safe_float(d.get("has_dynamic_relocs"))
        name = d.get("name")
        if name in _DD_IDX:
            dd_i = _DD_IDX[name]
            vec[dd_val_off + dd_i * 2] = _safe_float(d.get("size"))
            vec[dd_val_off + dd_i * 2 + 1] = _safe_float(d.get("virtual_address"))
    idx += 2 + len(DATA_DIRECTORY_NAMES) * 2

    # 10. Authenticode / pefilewarnings / richheader (4)
    auth = rec.get("authenticode") or {}
    num_certs = _safe_float(auth.get("num_certs"))
    sec_dd_size = vec[dd_val_off + _DD_IDX["SECURITY"] * 2]
    vec[idx] = 1.0 if (num_certs > 0 or sec_dd_size > 0) else 0.0
    vec[idx + 1] = float(len(rec.get("pefilewarnings") or ()))
    rich = rec.get("richheader") or []
    vec[idx + 2] = 1.0 if len(rich) > 0 else 0.0
    vec[idx + 3] = float(len(rich))
    idx += 4

    assert idx == FEATURE_DIM, f"Expected {FEATURE_DIM}, got {idx}"
    return vec


def _decode_flags(mask: int, flag_dict: dict[Any, Any], prefix: str) -> list[str]:
    out = []
    for name, val in flag_dict.items():
        if isinstance(name, str) and isinstance(val, int) and name.startswith(prefix) and (mask & val):
            out.append(name[len(prefix) :])
    return out


def extract_pe_record_from_bytes(raw_bytes: bytes) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Parse raw PE bytes into an EMBER2024-compatible record + human-readable summary."""
    if not raw_bytes or len(raw_bytes) < 64 or raw_bytes[:2] != b"MZ":
        return None, {"is_pe": False}

    pe = None
    try:
        pe = pefile.PE(data=raw_bytes, fast_load=False)
    except Exception as exc:
        return None, {"is_pe": False, "parse_error": str(exc)}

    try:
        file_size = len(raw_bytes)
        arr = np.frombuffer(raw_bytes, dtype=np.uint8)
        hist = np.bincount(arr, minlength=256).tolist()
        be = _compute_byte_entropy_histogram(arr).tolist()
        file_entropy = _shannon_entropy_bytes(raw_bytes)
        strings_dict = _extract_strings_dict(raw_bytes)

        if not hasattr(pe, "FILE_HEADER") or not hasattr(pe, "OPTIONAL_HEADER"):
            return None, {"is_pe": False, "parse_error": "Missing PE COFF/Optional headers"}

        # Headers
        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        dh = getattr(pe, "DOS_HEADER", None)

        machine_str = pefile.MACHINE_TYPE.get(fh.Machine, f"0x{fh.Machine:x}")
        coff_chars = _decode_flags(
            fh.Characteristics, pefile.IMAGE_CHARACTERISTICS, "IMAGE_FILE_"
        )
        subsys_str = pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN")
        dll_chars = _decode_flags(
            oh.DllCharacteristics,
            pefile.DLL_CHARACTERISTICS,
            "IMAGE_DLLCHARACTERISTICS_",
        )

        dos_dict = {
            field: int(getattr(dh, field, 0))
            for field in DOS_FIELDS
        }

        opt_dict = {
            "magic": int(oh.Magic),
            "subsystem": subsys_str,
            "major_image_version": int(oh.MajorImageVersion),
            "minor_image_version": int(oh.MinorImageVersion),
            "major_linker_version": int(oh.MajorLinkerVersion),
            "minor_linker_version": int(oh.MinorLinkerVersion),
            "major_operating_system_version": int(oh.MajorOperatingSystemVersion),
            "minor_operating_system_version": int(oh.MinorOperatingSystemVersion),
            "major_subsystem_version": int(oh.MajorSubsystemVersion),
            "minor_subsystem_version": int(oh.MinorSubsystemVersion),
            "sizeof_code": int(oh.SizeOfCode),
            "sizeof_headers": int(oh.SizeOfHeaders),
            "sizeof_image": int(oh.SizeOfImage),
            "sizeof_initialized_data": int(oh.SizeOfInitializedData),
            "sizeof_uninitialized_data": int(oh.SizeOfUninitializedData),
            "sizeof_stack_reserve": int(oh.SizeOfStackReserve),
            "sizeof_stack_commit": int(oh.SizeOfStackCommit),
            "sizeof_heap_reserve": int(oh.SizeOfHeapReserve),
            "sizeof_heap_commit": int(oh.SizeOfHeapCommit),
            "address_of_entrypoint": int(oh.AddressOfEntryPoint),
            "base_of_code": int(oh.BaseOfCode),
            "base_of_data": int(getattr(oh, "BaseOfData", 0)),
            "image_base": int(oh.ImageBase),
            "section_alignment": int(oh.SectionAlignment),
            "checksum": int(oh.CheckSum),
            "number_of_rvas_and_sizes": int(oh.NumberOfRvaAndSizes),
            "dll_characteristics": dll_chars,
        }

        coff_dict = {
            "timestamp": int(fh.TimeDateStamp),
            "machine": machine_str,
            "number_of_sections": int(fh.NumberOfSections),
            "number_of_symbols": int(fh.NumberOfSymbols),
            "sizeof_optional_header": int(fh.SizeOfOptionalHeader),
            "pointer_to_symbol_table": int(fh.PointerToSymbolTable),
            "characteristics": coff_chars,
        }

        # Sections & overlay
        ep_rva = int(oh.AddressOfEntryPoint)
        entry_sec_name = ""
        sections_list = []
        max_raw_end = 0
        wx_sections = []
        high_entropy_sections = []

        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            raw_sz = int(sec.SizeOfRawData)
            vsz = int(sec.Misc_VirtualSize)
            ptr_raw = int(sec.PointerToRawData)
            max_raw_end = max(max_raw_end, ptr_raw + raw_sz)

            sec_bytes = sec.get_data() if raw_sz > 0 else b""
            sec_ent = _shannon_entropy_bytes(sec_bytes)
            size_ratio = float(raw_sz) / float(file_size) if file_size else 0.0
            vsize_ratio = float(vsz) / float(raw_sz) if raw_sz > 0 else 0.0
            props = _decode_flags(
                sec.Characteristics, pefile.SECTION_CHARACTERISTICS, "IMAGE_SCN_"
            )

            if sec.VirtualAddress <= ep_rva < sec.VirtualAddress + max(vsz, raw_sz):
                entry_sec_name = sec_name

            if "MEM_WRITE" in props and "MEM_EXECUTE" in props:
                wx_sections.append(sec_name or "<unnamed>")
            if sec_ent >= 7.2:
                high_entropy_sections.append(f"{sec_name or '<unnamed>'} ({sec_ent:.2f})")

            sections_list.append({
                "name": sec_name,
                "size": raw_sz,
                "entropy": sec_ent,
                "vsize": vsz,
                "size_ratio": size_ratio,
                "vsize_ratio": vsize_ratio,
                "props": props,
            })

        overlay_bytes = raw_bytes[max_raw_end:] if 0 < max_raw_end < file_size else b""
        overlay_dict = {
            "size": len(overlay_bytes),
            "size_ratio": float(len(overlay_bytes)) / float(file_size) if file_size else 0.0,
            "entropy": _shannon_entropy_bytes(overlay_bytes),
        }

        # Imports
        imports_dict: dict[str, list[str]] = {}
        suspicious_api_hits: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = (
                    entry.dll.decode("utf-8", errors="replace")
                    if isinstance(entry.dll, bytes)
                    else str(entry.dll)
                )
                funcs: list[str] = []
                for imp in entry.imports:
                    if imp.name:
                        fn = imp.name.decode("utf-8", errors="replace")
                    else:
                        fn = f"ord_{imp.ordinal}"
                    funcs.append(fn)
                    if fn.lower() in HIGH_SIGNAL_APIS and len(suspicious_api_hits) < 25:
                        suspicious_api_hits.append(f"{dll_name}!{fn}")
                imports_dict[dll_name] = funcs

        # Exports
        exports_list: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.name:
                    exports_list.append(sym.name.decode("utf-8", errors="replace"))
                else:
                    exports_list.append(f"ord_{sym.ordinal}")

        # Data directories
        has_relocs = 1 if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC") else 0
        dd_entries: list[dict[str, Any]] = [
            {"has_relocs": has_relocs, "has_dynamic_relocs": 0}
        ]
        sec_dir_size = 0
        for idx_dd, dd_name in enumerate(DATA_DIRECTORY_NAMES):
            if idx_dd < len(oh.DATA_DIRECTORY):
                dd = oh.DATA_DIRECTORY[idx_dd]
                sz = int(dd.Size)
                va = int(dd.VirtualAddress)
                if dd_name == "SECURITY":
                    sec_dir_size = sz
                dd_entries.append({"name": dd_name, "size": sz, "virtual_address": va})
            else:
                dd_entries.append({"name": dd_name, "size": 0, "virtual_address": 0})

        # Rich header & warnings
        rich_entries = []
        rich_hdr = pe.parse_rich_header()
        if isinstance(rich_hdr, dict) and rich_hdr.get("values"):
            rich_entries = list(rich_hdr["values"])

        warnings = list(pe.get_warnings() or [])

        record = {
            "histogram": hist,
            "byteentropy": be,
            "strings": strings_dict,
            "general": {
                "size": file_size,
                "entropy": file_entropy,
                "is_pe": 1,
                "start_bytes": list(raw_bytes[:4]),
            },
            "header": {
                "coff": coff_dict,
                "optional": opt_dict,
                "dos": dos_dict,
            },
            "section": {
                "entry": entry_sec_name,
                "sections": sections_list,
                "overlay": overlay_dict,
            },
            "imports": imports_dict,
            "exports": exports_list,
            "datadirectories": dd_entries,
            "authenticode": {"num_certs": 1 if sec_dir_size > 0 else 0},
            "pefilewarnings": warnings,
            "richheader": rich_entries,
        }

        summary = {
            "is_pe": True,
            "machine": machine_str,
            "is_dll": "DLL" in coff_chars,
            "subsystem": subsys_str,
            "file_entropy": round(file_entropy, 3),
            "num_sections": len(sections_list),
            "wx_sections": wx_sections,
            "high_entropy_sections": high_entropy_sections,
            "overlay_size": overlay_dict["size"],
            "num_import_dlls": len(imports_dict),
            "num_import_funcs": sum(len(v) for v in imports_dict.values()),
            "imported_dlls": list(imports_dict.keys())[:20],
            "suspicious_apis": suspicious_api_hits,
            "num_exports": len(exports_list),
            "has_authenticode": sec_dir_size > 0,
            "num_warnings": len(warnings),
            "num_strings": strings_dict["numstrings"],
            "string_indicators": sorted(strings_dict["string_counts"].keys()),
        }
        return record, summary
    finally:
        if pe is not None:
            pe.close()


def extract_pe_features_from_bytes(
    raw_bytes: bytes,
) -> tuple[np.ndarray | None, dict[str, Any]]:
    """Extract EMBER2024 feature vector and PE summary from raw bytes."""
    record, summary = extract_pe_record_from_bytes(raw_bytes)
    if record is None:
        return None, summary
    return vectorize_ember_record(record), summary


def extract_pe_features_from_file(
    file_path: str,
) -> tuple[np.ndarray | None, dict[str, Any]]:
    """Read a PE binary from disk and return its EMBER2024 feature vector + summary."""
    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
    return extract_pe_features_from_bytes(raw_bytes)
