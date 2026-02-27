"""
Async web crawler for file-exposure and PII-leak detection.

Uses httpx (already in requirements) + Python's built-in html.parser.
"""
import asyncio
import re

from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from app.core.logging import get_logger

logger = get_logger(__name__)

# ──────────────────────────────────────────────
# File-type classification
# ──────────────────────────────────────────────

SENSITIVE_EXTS: Dict[str, str] = {
    # sensitive config/data → HIGH
    "sql": "high", "bak": "high", "backup": "high",
    "env": "high", "key": "high", "pem": "high",
    "crt": "high", "cer": "high", "p12": "high", "pfx": "high",
    "htpasswd": "high", "shadow": "high", "passwd": "high",
}

DOCUMENT_EXTS: Dict[str, str] = {
    # office docs → MEDIUM
    "pdf": "medium", "doc": "medium", "docx": "medium",
    "xls": "medium", "xlsx": "medium", "ppt": "medium", "pptx": "medium",
    "odt": "medium", "ods": "medium", "odp": "medium",
    # archives → MEDIUM
    "zip": "medium", "rar": "medium", "tar": "medium",
    "gz": "medium", "tgz": "medium", "7z": "medium", "bz2": "medium",
    # logs / plain config → LOW
    "log": "low", "conf": "low", "config": "low",
    "ini": "low", "yaml": "low", "yml": "low",
    "xml": "low", "json": "low", "csv": "low", "txt": "low",
    "properties": "low",
}

ALL_FILE_EXTS = {**SENSITIVE_EXTS, **DOCUMENT_EXTS}

# ──────────────────────────────────────────────
# PII patterns  (Chinese-context focused)
# ──────────────────────────────────────────────

_PHONE_RE = re.compile(
    r'(?<!\d)(1[3-9]\d{9})(?!\d)'
)
_EMAIL_RE = re.compile(
    r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,7}'
)
_ID_CARD_RE = re.compile(
    r'(?<!\d)'
    r'([1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])'
    r'(?!\d)'
)
_BANK_CARD_RE = re.compile(
    r'(?<!\d)'
    r'(4\d{15}|5[1-5]\d{14}|62\d{14,17}|3[47]\d{13})'
    r'(?!\d)'
)
_QQ_RE = re.compile(
    r'(?<!\d)([1-9]\d{4,10})(?!\d)'
)
_LANDLINE_RE = re.compile(
    r'(?<!\d)(0\d{2,3}[-\s]\d{7,8})(?!\d)'
)
_PASSPORT_RE = re.compile(
    r'(?<![A-Z])([GE]\d{8})(?![0-9])'
)
_USCC_RE = re.compile(
    r'(?<![A-Z0-9])([0-9A-HJ-NP-RT-UW-Y]{2}\d{6}[0-9A-HJ-NP-RT-UW-Y]{10})(?![A-Z0-9])'
)

# Extracts absolute URLs from raw HTML (catches JS strings, data-attrs, comments, etc.)
_URL_RE = re.compile(r'https?://[^\s\'"<>()\[\]{}\\|^`]+')

PII_PATTERNS = {
    "phone":     (_PHONE_RE,     "medium"),
    "email":     (_EMAIL_RE,     "medium"),
    "id_card":   (_ID_CARD_RE,   "high"),
    "bank_card": (_BANK_CARD_RE, "high"),
    "qq":        (_QQ_RE,        "medium"),
    "landline":  (_LANDLINE_RE,  "low"),
    "passport":  (_PASSPORT_RE,  "high"),
    "uscc":      (_USCC_RE,      "medium"),
}

PII_LABELS = {
    "phone":     "手机号",
    "email":     "邮箱",
    "id_card":   "身份证",
    "bank_card": "银行卡",
    "qq":        "QQ号",
    "landline":  "固话",
    "passport":  "护照号",
    "uscc":      "统一社会信用代码",
}


def _mask_phone(v: str) -> str:
    return v[:3] + "****" + v[-4:]

def _mask_email(v: str) -> str:
    local, _, domain = v.partition("@")
    if len(local) <= 2:
        return local[0] + "***@" + domain
    return local[0] + "***" + local[-1] + "@" + domain

def _mask_id_card(v: str) -> str:
    return v[:6] + "****" + v[-4:]

def _mask_bank_card(v: str) -> str:
    return v[:4] + "****" + v[-4:]

def _mask_qq(v: str) -> str:
    if len(v) <= 4:
        return v[0] + "***"
    return v[:2] + "****" + v[-2:]

def _mask_landline(v: str) -> str:
    sep_idx = next((i for i, c in enumerate(v) if c in "-\t "), len(v))
    area = v[:sep_idx]
    num  = v[sep_idx + 1:]
    masked_num = num[:2] + "****" + num[-2:] if len(num) > 4 else "****"
    return area + "-" + masked_num

def _mask_passport(v: str) -> str:
    return v[0] + "****" + v[-4:]

def _mask_uscc(v: str) -> str:
    return v[:4] + "****" + v[-4:]

_MASKERS = {
    "phone":     _mask_phone,
    "email":     _mask_email,
    "id_card":   _mask_id_card,
    "bank_card": _mask_bank_card,
    "qq":        _mask_qq,
    "landline":  _mask_landline,
    "passport":  _mask_passport,
    "uscc":      _mask_uscc,
}

MAX_SAMPLES = 3   # max distinct samples stored per PII type per page


def detect_pii(text: str) -> Tuple[List[str], Dict[str, List[str]], str]:
    """
    Scan plain text for PII patterns.
    Returns: (pii_types, pii_samples, worst_severity)
      pii_types   — list of matched type names
      pii_samples — {type: [masked_value, …]}
      severity    — "high" | "medium" | "low" | None
    """
    types_found: List[str] = []
    samples: Dict[str, List[str]] = {}
    worst = None

    for ptype, (pattern, sev) in PII_PATTERNS.items():
        matches = list(dict.fromkeys(pattern.findall(text)))  # unique, ordered
        if not matches:
            continue
        types_found.append(ptype)
        samples[ptype] = [m for m in matches[:MAX_SAMPLES]]
        if worst is None or (sev == "high"):
            worst = sev

    return types_found, samples, worst  # type: ignore[return-value]


# ──────────────────────────────────────────────
# HTML parser for link + text extraction
# ──────────────────────────────────────────────

class _PageParser(HTMLParser):
    """Extract all hyperlinks and visible text from an HTML page."""

    _LINK_ATTRS = {
        "a": "href", "link": "href", "area": "href",
        "script": "src", "img": "src", "source": "src",
        "iframe": "src", "frame": "src", "embed": "src",
        "object": "data", "video": "src", "audio": "src",
        "form": "action",
    }
    _SKIP_TAGS = {"script", "style", "head", "meta", "noscript"}

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: List[str] = []
        self._skip_depth = 0
        self._text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs):
        tag = tag.lower()
        if tag in self._SKIP_TAGS:
            self._skip_depth += 1
        attr_key = self._LINK_ATTRS.get(tag)
        if attr_key:
            val = dict(attrs).get(attr_key, "").strip()
            if not val:
                pass
            elif val.startswith("mailto:"):
                # Extract email address into text so detect_pii() can find it
                email = val[7:].split("?")[0].strip()
                if email:
                    self._text_parts.append(email)
            elif val.startswith("tel:"):
                # Extract phone number into text so detect_pii() can find it
                self._text_parts.append(val[4:].strip())
            elif "/cdn-cgi/l/email-protection#" in val:
                # Cloudflare Email Protection: XOR decode
                try:
                    enc = val.split("#", 1)[1]
                    key = int(enc[:2], 16)
                    email = "".join(chr(int(enc[i:i+2], 16) ^ key) for i in range(2, len(enc), 2))
                    if "@" in email:
                        self._text_parts.append(email)
                except Exception:
                    pass
            elif not val.startswith(("javascript:", "#", "data:")):
                abs_url = urljoin(self.base_url, val)
                self.links.append(abs_url)

    def handle_endtag(self, tag: str):
        if tag.lower() in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)

    def handle_data(self, data: str):
        if self._skip_depth == 0:
            self._text_parts.append(data)

    @property
    def text(self) -> str:
        return " ".join(self._text_parts)


# ──────────────────────────────────────────────
# Result dataclasses
# ──────────────────────────────────────────────

@dataclass
class FileFinding:
    url: str
    page_url: str
    file_type: str
    file_name: str
    severity: str


@dataclass
class PiiFinding:
    url: str          # the page URL where PII was found
    pii_types: List[str]
    pii_samples: Dict[str, List[str]]
    severity: str


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def _normalize_url(raw: str) -> str:
    """Ensure URL has a scheme."""
    raw = raw.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    return "http://" + raw


def _url_scope_key(url: str) -> str:
    """Return 'scheme://netloc' for same-origin checking."""
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _get_file_ext(url: str) -> Optional[str]:
    path = urlparse(url).path
    suffix = PurePosixPath(path).suffix.lstrip(".").lower()
    return suffix if suffix else None


def _canonicalize(url: str) -> str:
    """Strip fragment; keep path/query."""
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, p.query, ""))


# ──────────────────────────────────────────────
# Main crawler
# ──────────────────────────────────────────────

class WebCrawler:
    def __init__(
        self,
        target_url: str,
        max_depth: int = 8,
        max_pages: int = 500,
        concurrency: int = 30,
        request_timeout: float = 12.0,
        cancel_event: Optional[asyncio.Event] = None,
    ):
        self.start_url = _normalize_url(target_url)
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.timeout = request_timeout
        self.cancel_event = cancel_event or asyncio.Event()
        self._scope = _url_scope_key(self.start_url)

    def _in_scope(self, url: str) -> bool:
        return _url_scope_key(url) == self._scope

    async def run(self) -> Tuple[List[FileFinding], List[PiiFinding]]:
        file_findings: List[FileFinding] = []
        pii_findings: List[PiiFinding] = []
        pii_seen_urls: Set[str] = set()
        visited: Set[str] = set()

        q: asyncio.Queue = asyncio.Queue()
        canon_start = _canonicalize(self.start_url)
        visited.add(canon_start)
        q.put_nowait((self.start_url, 0))

        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; Hunt3r-Scanner/1.0)",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }

        async with httpx.AsyncClient(
            headers=headers,
            timeout=self.timeout,
            follow_redirects=True,
            verify=False,
            limits=httpx.Limits(
                max_connections=self.concurrency + 5,
                max_keepalive_connections=self.concurrency,
            ),
        ) as client:

            async def worker():
                while True:
                    url, depth = await q.get()
                    try:
                        if self.cancel_event.is_set():
                            continue
                        page_findings, page_pii, new_links = await self._fetch_page(
                            client, url, depth
                        )
                        # No await between these ops → atomic in asyncio
                        file_findings.extend(page_findings)
                        if page_pii and url not in pii_seen_urls:
                            pii_seen_urls.add(url)
                            pii_findings.append(page_pii)
                        if depth < self.max_depth and not self.cancel_event.is_set():
                            for link in new_links:
                                lc = _canonicalize(link)
                                if lc not in visited and len(visited) < self.max_pages:
                                    visited.add(lc)
                                    q.put_nowait((link, depth + 1))
                    finally:
                        q.task_done()

            tasks = [asyncio.create_task(worker()) for _ in range(self.concurrency)]
            await q.join()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        logger.info(
            "Web crawl finished",
            start=self.start_url,
            pages_visited=len(visited),
            file_findings=len(file_findings),
            pii_findings=len(pii_findings),
        )
        return file_findings, pii_findings

    async def _fetch_page(
        self,
        client: httpx.AsyncClient,
        url: str,
        depth: int,
    ) -> Tuple[List[FileFinding], Optional[PiiFinding], List[str]]:
        """
        Fetch one URL.
        Returns: (file_findings, pii_finding_or_None, html_links_to_enqueue)
        """
        try:
            resp = await client.get(url)
        except Exception as e:
            logger.debug("Fetch failed", url=url, error=str(e))
            return [], None, []

        content_type = resp.headers.get("content-type", "")
        file_findings: List[FileFinding] = []
        next_links: List[str] = []

        if "html" not in content_type and "xml" not in content_type:
            return [], None, []

        try:
            html = resp.text
        except Exception:
            return [], None, []

        parser = _PageParser(url)
        try:
            parser.feed(html)
        except Exception:
            pass

        # Merge HTML-parsed links with absolute URLs regex-scanned from raw HTML
        # (catches JS strings, onclick handlers, data-attrs, HTML comments, etc.)
        all_links: List[str] = list(parser.links)
        for m in _URL_RE.finditer(html):
            raw = m.group().rstrip(".,;:!?'\"")
            if raw.startswith(("http://", "https://")):
                all_links.append(raw)

        seen_links: Set[str] = set()
        seen_file_urls: Set[str] = set()

        for link in all_links:
            if not link.startswith(("http://", "https://")):
                continue
            link_canon = _canonicalize(link)
            if link_canon in seen_links:
                continue
            seen_links.add(link_canon)

            ext = _get_file_ext(link)
            if ext and ext in ALL_FILE_EXTS:
                if link not in seen_file_urls:
                    seen_file_urls.add(link)
                    file_name = PurePosixPath(urlparse(link).path).name or link
                    sev = ALL_FILE_EXTS[ext]
                    file_findings.append(FileFinding(
                        url=link,
                        page_url=url,
                        file_type=ext,
                        file_name=file_name,
                        severity=sev,
                    ))
            elif self._in_scope(link):
                next_links.append(link)

        # PII scan on visible text
        pii_finding: Optional[PiiFinding] = None
        text = parser.text
        if text.strip():
            pii_types, pii_samples, sev = detect_pii(text)
            if pii_types:
                pii_finding = PiiFinding(
                    url=url,
                    pii_types=pii_types,
                    pii_samples=pii_samples,
                    severity=sev,
                )

        return file_findings, pii_finding, next_links
