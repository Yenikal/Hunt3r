"""Claude AI integration for vulnerability analysis."""
import json

import anthropic
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.system_setting import SystemSetting
from app.models.vulnerability import Vulnerability

_ANALYSIS_TOOL = {
    "name": "report_vuln_analysis",
    "description": "输出漏洞分析报告",
    "input_schema": {
        "type": "object",
        "properties": {
            "impact": {
                "type": "string",
                "description": "攻击者实际能做什么，具体业务影响（2-3段）",
            },
            "remediation": {
                "type": "string",
                "description": "分步骤修复建议",
            },
            "why_severity": {
                "type": "string",
                "description": "为何评为该严重级别的简要说明",
            },
        },
        "required": ["impact", "remediation", "why_severity"],
    },
}


async def get_claude_key(db: AsyncSession) -> str | None:
    r = await db.get(SystemSetting, "claude_api_key")
    return r.value if r else None


async def analyze_vuln(vuln: Vulnerability, db: AsyncSession) -> dict:
    key = await get_claude_key(db)
    if not key:
        raise ValueError("Claude API Key 未配置")

    client = anthropic.Anthropic(api_key=key)
    prompt = (
        "你是一名专业网络安全分析师，请分析以下漏洞，调用工具输出分析报告。\n"
        "每个字段控制在150字以内，简明扼要。\n\n"
        "漏洞信息：\n"
        f"- 模板ID: {vuln.template_id}\n"
        f"- 模板名: {vuln.template_name or 'N/A'}\n"
        f"- 严重程度: {vuln.severity}\n"
        f"- CVE: {vuln.cve_id or 'N/A'}\n"
        f"- CVSS: {vuln.cvss_score or 'N/A'}\n"
        f"- 发现位置: {vuln.matched_at}\n"
        f"- 标签: {', '.join(vuln.tags or [])}\n"
        f"- 参考: {', '.join((vuln.references or [])[:3])}\n"
        f"- 提取结果: {json.dumps(vuln.extracted_results, ensure_ascii=False) if vuln.extracted_results else 'N/A'}\n"
    )

    msg = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=4096,
        tools=[_ANALYSIS_TOOL],
        tool_choice={"type": "any"},
        messages=[{"role": "user", "content": prompt}],
    )

    for block in msg.content:
        if block.type == "tool_use" and block.name == "report_vuln_analysis":
            return block.input

    raise RuntimeError("AI 未返回分析结果")
