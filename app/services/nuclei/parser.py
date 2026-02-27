"""Parse Nuclei JSONL output files."""
import json
from pathlib import Path
from typing import List

from app.core.config import get_settings
from app.core.logging import get_logger
from .models import NucleiFinding

logger = get_logger(__name__)


def _truncate(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="replace") + "\n[TRUNCATED]"


def _parse_finding(obj: dict, max_response_bytes: int) -> NucleiFinding:
    info = obj.get("info", {}) or {}
    template_id = obj.get("template-id") or obj.get("templateID") or ""

    # CVE extraction
    classification = info.get("classification", {}) or {}
    cve_ids = classification.get("cve-id", []) or []
    if isinstance(cve_ids, str):
        cve_ids = [cve_ids]
    cve_id = cve_ids[0] if cve_ids else None

    # CVSS
    cvss_score = classification.get("cvss-score") or classification.get("cvss_score")
    try:
        cvss_score = float(cvss_score) if cvss_score is not None else None
    except (TypeError, ValueError):
        cvss_score = None

    # Tags
    tags_raw = info.get("tags", []) or []
    if isinstance(tags_raw, str):
        tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
    else:
        tags = [str(t) for t in tags_raw if t]

    # References
    references = info.get("reference", []) or []
    if isinstance(references, str):
        references = [references]

    # Request/response evidence
    request = obj.get("request") or ""
    response = obj.get("response") or ""
    if response:
        response = _truncate(response, max_response_bytes)

    # Extracted results
    extracted = obj.get("extracted-results") or obj.get("extractedResults") or []

    return NucleiFinding(
        template_id=template_id,
        template_name=info.get("name") or template_id,
        severity=info.get("severity", "unknown").lower(),
        matched_at=obj.get("matched-at") or obj.get("matchedAt") or "",
        matcher_name=obj.get("matcher-name") or obj.get("matcherName"),
        cvss_score=cvss_score,
        cve_id=cve_id,
        tags=tags,
        references=references,
        extracted_results=extracted if isinstance(extracted, list) else [extracted],
        curl_command=obj.get("curl-command") or obj.get("curlCommand"),
        request=request or None,
        response=response or None,
        remediation=info.get("remediation"),
        raw=obj,
    )


def parse_file(path: Path) -> List[NucleiFinding]:
    """Parse a Nuclei JSONL output file."""
    settings = get_settings()
    max_resp = settings.MAX_RESPONSE_SIZE_BYTES

    if not path.exists():
        logger.warning("Nuclei output file not found", path=str(path))
        return []

    findings: List[NucleiFinding] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line_num, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    finding = _parse_finding(obj, max_resp)
                    if finding.template_id and finding.matched_at:
                        findings.append(finding)
            except json.JSONDecodeError:
                logger.debug("Skipping non-JSON line", line_num=line_num)

    logger.info("Parsed nuclei output", path=str(path), findings=len(findings))
    return findings
