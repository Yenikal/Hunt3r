"""Dataclasses for parsed Nuclei JSONL output."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NucleiFinding:
    template_id: str
    template_name: Optional[str]
    severity: str
    matched_at: str
    matcher_name: Optional[str] = None
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    extracted_results: List[Any] = field(default_factory=list)
    curl_command: Optional[str] = None
    request: Optional[str] = None
    response: Optional[str] = None  # truncated
    remediation: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
