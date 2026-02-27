// ===== Severity =====
export const SEVERITY_CONFIG = {
  critical: { label: '严重', type: 'danger', color: '#ff4949' },
  high:     { label: '高危', type: 'warning', color: '#e6811a' },
  medium:   { label: '中危', type: '', color: '#e6a23c' },
  low:      { label: '低危', type: 'info', color: '#909399' },
  info:     { label: '信息', type: 'info', color: '#909399' },
  unknown:  { label: '未知', type: 'info', color: '#c0c4cc' },
}

export function severityType(s) {
  return SEVERITY_CONFIG[s]?.type || 'info'
}
export function severityLabel(s) {
  return SEVERITY_CONFIG[s]?.label || s
}

// ===== Scan status =====
export const STATUS_CONFIG = {
  pending:            { label: '等待中', type: 'info' },
  running:            { label: '运行中', type: 'primary' },
  discovery_complete: { label: '发现完成', type: 'success' },
  vuln_scanning:      { label: '漏洞扫描中', type: 'warning' },
  completed:          { label: '已完成', type: 'success' },
  failed:             { label: '失败', type: 'danger' },
  cancelled:          { label: '已取消', type: 'info' },
}

export function statusType(s) {
  return STATUS_CONFIG[s]?.type || 'info'
}
export function statusLabel(s) {
  return STATUS_CONFIG[s]?.label || s
}

export const TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled'])
export const ACTIVE_STATUSES = new Set(['pending', 'running', 'discovery_complete', 'vuln_scanning'])

// ===== Scan type =====
export const SCAN_TYPE_LABELS = {
  discovery: '资产发现',
  vuln_scan: '漏洞扫描',
  full:      '全量扫描',
  web_crawl: 'Web爬取',
}

// ===== Web Finding =====
export const WEB_FINDING_TYPE_LABELS = {
  file_exposure: '文件泄露',
  pii_leak:      '信息泄露',
}

export const WEB_FINDING_STATUS_OPTIONS = [
  { value: 'open', label: '待处理' },
  { value: 'reviewed', label: '已审核' },
  { value: 'false_positive', label: '误报' },
]

export function webFindingStatusLabel(s) {
  return WEB_FINDING_STATUS_OPTIONS.find(o => o.value === s)?.label || s
}

export function webFindingTypeLabel(t) {
  return WEB_FINDING_TYPE_LABELS[t] || t
}

// ===== Vuln status =====
export const VULN_STATUS_OPTIONS = [
  { value: 'open', label: '开放' },
  { value: 'confirmed', label: '已确认' },
  { value: 'false_positive', label: '误报' },
  { value: 'mitigated', label: '已缓解' },
  { value: 'accepted_risk', label: '接受风险' },
]

export function vulnStatusLabel(s) {
  return VULN_STATUS_OPTIONS.find(o => o.value === s)?.label || s
}

// ===== Formatters =====
export function formatDate(dt) {
  if (!dt) return '-'
  return new Date(dt).toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

export function formatDuration(seconds) {
  if (seconds == null) return '-'
  const s = Math.round(seconds)
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
}

export function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`
}

// ===== Parse targets input =====
export function parseTargets(text) {
  return text
    .split(/[\n,，\s]+/)
    .map(t => t.trim())
    .filter(Boolean)
}
