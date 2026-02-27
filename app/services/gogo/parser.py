"""Parse gogo jsonlines output (stdout captured from -o jl).

gogo nightly 实际输出格式（每行一个 JSON）：
{
  "ip": "192.168.3.172",
  "port": "22",
  "protocol": "tcp",
  "status": "open",
  "frameworks": {
    "ssh": {
      "name": "ssh",
      "tags": ["fingers","tcpfingers"],
      "attributes": {"part":"a","version":"9.6p1"}
    }
  },
  "title": "SSH-2.0-OpenSSH_9.6p1",
  "timing": 18
}
"""
import gzip
import json
from pathlib import Path
from typing import List

from app.core.logging import get_logger
from .models import GogoResult

logger = get_logger(__name__)

GZIP_MAGIC = b"\x1f\x8b"


def _read_data(path: Path) -> bytes:
    raw = path.read_bytes()
    if raw[:2] == GZIP_MAGIC:
        return gzip.decompress(raw)
    return raw


def _extract_frameworks(fw_raw) -> List[str]:
    """从 gogo frameworks 字段提取框架名列表."""
    if not fw_raw:
        return []
    if isinstance(fw_raw, dict):
        names = []
        for key, val in fw_raw.items():
            if isinstance(val, dict):
                names.append(val.get("name", key))
            else:
                names.append(key)
        return names
    if isinstance(fw_raw, list):
        return [str(x) for x in fw_raw if x]
    return []


def _extract_version(fw_raw) -> str:
    """从 frameworks.*.attributes.version 提取版本号."""
    if not fw_raw or not isinstance(fw_raw, dict):
        return ""
    for key, val in fw_raw.items():
        if isinstance(val, dict):
            attrs = val.get("attributes", {}) or {}
            ver = attrs.get("version", "")
            if ver:
                return str(ver)
    return ""


def _parse_single(obj: dict) -> GogoResult:
    ip = obj.get("ip", "")
    port_raw = obj.get("port", 0)
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        port = 0

    fw_raw = obj.get("frameworks", {})
    frameworks = _extract_frameworks(fw_raw)
    service_version = _extract_version(fw_raw)

    # service name: first framework name, or title hint
    service = frameworks[0] if frameworks else None

    # gogo 的 status 字段：TCP 服务 = "open"，HTTP 服务 = HTTP状态码字符串如 "200"
    status_raw = str(obj.get("status", ""))
    status_code = None
    try:
        code = int(status_raw)
        if 100 <= code < 600:
            status_code = code
    except (ValueError, TypeError):
        pass

    title = obj.get("title") or ""
    # 去掉 gogo title 中的 "HTTP/x.x NNN " 前缀（冗余）
    if title.startswith("HTTP/"):
        parts = title.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            title = parts[2] if len(parts) > 2 else ""

    return GogoResult(
        ip=ip,
        port=port,
        protocol=obj.get("protocol", "tcp") or "tcp",
        host=obj.get("hostname") or None,
        title=title or None,
        middleware=service,
        frameworks=frameworks,
        os=obj.get("os") or None,
        banner=title or None,
        status_code=status_code,
        service=service,
        raw=obj,
    )


def parse_file(path: Path) -> List[GogoResult]:
    """Parse a gogo output file (jsonlines from stdout)."""
    if not path.exists():
        logger.warning("gogo output file not found", path=str(path))
        return []

    try:
        data = _read_data(path)
    except Exception as e:
        logger.error("Failed to read gogo output", path=str(path), error=str(e))
        return []

    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    results: List[GogoResult] = []

    # Try JSON array first (legacy)
    if text.startswith("["):
        try:
            items = json.loads(text)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("ip"):
                        try:
                            results.append(_parse_single(item))
                        except Exception:
                            pass
                if results:
                    logger.info("Parsed gogo JSON array", path=str(path), count=len(results))
                    return results
        except json.JSONDecodeError:
            pass

    # JSONL: one JSON per line（gogo -o jl 输出）
    for line_num, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("["):
            # 跳过 gogo 的进度行（"[*] ...", "[+] ..."）
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("ip") and obj.get("port"):
                # 接受所有非关闭状态：
                # TCP: "open" | HTTP: "200","301","403" 等状态码均为已开放服务
                status = str(obj.get("status", "open")).lower()
                if status not in ("closed", "filtered", "false"):
                    results.append(_parse_single(obj))
        except json.JSONDecodeError:
            pass

    logger.info("Parsed gogo JSONL", path=str(path), count=len(results))
    return results
