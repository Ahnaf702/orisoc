"""Finds addresses, domains, web addresses and hashes in any text.

Reports write them so that nobody clicks on them: hxxp://bad[.]example. Those are read too. The
result is a list of candidates, not a verdict: a text about an attack also names harmless things.
"""

import re
from typing import Any

from app.siem.schema import clean_ip, is_public

_DEFANG = (
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\bhxxp", re.I), "http"),
    (re.compile(r"\[:\]|\[://\]"), lambda m: "://" if "/" in m[0] else ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
)  # fmt: skip
_URL = re.compile(r"\bhttps?://[^\s\"'<>\\^`{|}]{3,2000}", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:]|\.\d)")
_HASH = re.compile(
    r"(?<![0-9a-zA-Z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-zA-Z])"
)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I
)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.)+[a-z]{2,24}\b", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
# The ends of file names that look like domains.
_FILES = frozenset(
    [
        "exe",
        "dll",
        "sys",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "js",
        "jar",
        "zip",
        "rar",
        "gz",
        "tar",
        "7z",
        "iso",
        "img",
        "doc",
        "docx",
        "docm",
        "xls",
        "xlsx",
        "xlsm",
        "ppt",
        "pptx",
        "pdf",
        "txt",
        "log",
        "csv",
        "json",
        "xml",
        "yml",
        "yaml",
        "ini",
        "conf",
        "cfg",
        "cs",
        "java",
        "cpp",
        "php",
        "asp",
        "aspx",
        "jsp",
        "html",
        "htm",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "bin",
        "dat",
        "tmp",
        "bak",
        "sql",
        "db",
        "lnk",
        "msi",
        "service",
        "socket",
        "local",
        "lan",
        "internal",
        "corp",
    ]
)
MAX_TEXT = 200_000


def refang(text: str) -> str:
    for pattern, replacement in _DEFANG:
        text = pattern.sub(replacement, text)
    return text


def extract(text: str, *, limit: int = 500, private: bool = False) -> list[tuple[str, str]]:
    """Kind and value, each one once, in the order of their kinds."""
    text = refang(text[:MAX_TEXT])
    found: dict[tuple[str, str], None] = {}
    urls = [m[0].rstrip(".,;:!?)]") for m in _URL.finditer(text)]
    for url in urls:
        found[("url", url)] = None
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(text):
            address = clean_ip(match[0])
            if address and (private or is_public(address)):
                found[("ip", address)] = None
    for match in _HASH.finditer(text):
        found[("hash", match[0].lower())] = None
    for match in _DOMAIN.finditer(text):
        name = match[0].lower()
        if name.rsplit(".", 1)[1] not in _FILES:
            found[("domain", name)] = None
    return list(found)[:limit]


def describe(text: str) -> dict[str, list[str]]:
    """For people: everything by kind, with mail addresses and vulnerabilities."""
    result: dict[str, Any] = {"ip": [], "domain": [], "url": [], "hash": [], "email": [], "cve": []}
    for kind, value in extract(text, private=True):
        result[kind].append(value)
    plain = refang(text[:MAX_TEXT])
    result["email"] = list(dict.fromkeys(m[0].lower() for m in _EMAIL.finditer(plain)))[:500]
    result["cve"] = list(dict.fromkeys(m[0].upper() for m in _CVE.finditer(plain)))[:500]
    return result
