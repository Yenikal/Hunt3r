<template>
  <div class="page">
    <div class="page-header">
      <h2>漏洞管理</h2>
      <div class="header-actions">
        <el-dropdown @command="handleExport">
          <el-button :icon="Download">
            导出<el-icon class="el-icon--right"><ArrowDown /></el-icon>
          </el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="json">导出 JSON</el-dropdown-item>
              <el-dropdown-item command="csv">导出 CSV</el-dropdown-item>
              <el-dropdown-item command="sarif">导出 SARIF</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </div>

    <!-- Summary cards -->
    <el-row :gutter="12" class="summary-row">
      <el-col v-for="item in summaryCards" :key="item.sev" :span="4">
        <el-card shadow="never" class="summary-card" :body-style="{ padding: '14px' }">
          <div class="summary-inner">
            <el-tag :type="item.type" size="large" class="summary-tag">{{ item.label }}</el-tag>
            <div class="summary-count">{{ item.count }}</div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Filters -->
    <el-card shadow="never" class="filter-card">
      <el-form inline>
        <el-form-item label="项目">
          <el-select v-model="filters.project_id" placeholder="全部" clearable style="width:170px" @change="loadVulns">
            <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="严重级别">
          <el-select v-model="filters.severity" multiple placeholder="全部" style="width:200px" collapse-tags @change="loadVulns">
            <el-option value="critical" label="严重" />
            <el-option value="high" label="高危" />
            <el-option value="medium" label="中危" />
            <el-option value="low" label="低危" />
            <el-option value="info" label="信息" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="filters.status" placeholder="全部" clearable style="width:120px" @change="loadVulns">
            <el-option v-for="s in vulnStatusOptions" :key="s.value" :value="s.value" :label="s.label" />
          </el-select>
        </el-form-item>
        <el-form-item label="CVE">
          <el-input v-model="filters.cve_id" placeholder="CVE-xxxx-xxxx" clearable style="width:160px" @change="loadVulns" />
        </el-form-item>
        <el-form-item label="模板">
          <el-input v-model="filters.template_id" placeholder="template-id" clearable style="width:160px" @change="loadVulns" />
        </el-form-item>
        <el-form-item>
          <el-button :icon="Refresh" @click="reset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Table -->
    <el-card shadow="never" style="margin-top:12px">
      <el-table :data="vulns" v-loading="loading" stripe @row-click="openDetail">
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small" effect="dark">
              {{ severityLabel(row.severity) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="模板名称" prop="template_name" min-width="200" show-overflow-tooltip />
        <el-table-column label="CVE" prop="cve_id" width="140">
          <template #default="{ row }">{{ row.cve_id || '-' }}</template>
        </el-table-column>
        <el-table-column label="CVSS" prop="cvss_score" width="70" align="center">
          <template #default="{ row }">{{ row.cvss_score ?? '-' }}</template>
        </el-table-column>
        <el-table-column label="匹配位置" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ row.matched_at }}</template>
        </el-table-column>
        <el-table-column label="状态" width="130" @click.stop>
          <template #default="{ row }">
            <el-select v-model="row.status" size="small" @change="updateStatus(row)" @click.stop>
              <el-option v-for="s in vulnStatusOptions" :key="s.value" :value="s.value" :label="s.label" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="发现时间" min-width="160">
          <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
        </el-table-column>
      </el-table>
      <div class="pagination-bar">
        <el-pagination
          v-model:current-page="page"
          :page-size="pageSize"
          :total="total"
          layout="total, prev, pager, next"
          @current-change="loadVulns"
          background
        />
      </div>
    </el-card>

    <!-- Detail Drawer -->
    <el-drawer v-model="detailVisible" title="漏洞详情" size="600px" direction="rtl">
      <div v-if="selectedVuln" class="detail-content">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="严重级别">
            <el-tag :type="severityType(selectedVuln.severity)" effect="dark" size="small">
              {{ severityLabel(selectedVuln.severity) }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">{{ vulnStatusLabel(selectedVuln.status) }}</el-descriptions-item>
          <el-descriptions-item label="模板 ID" :span="2">{{ selectedVuln.template_id }}</el-descriptions-item>
          <el-descriptions-item label="模板名称" :span="2">{{ selectedVuln.template_name }}</el-descriptions-item>
          <el-descriptions-item label="CVE">{{ selectedVuln.cve_id || '-' }}</el-descriptions-item>
          <el-descriptions-item label="CVSS">{{ selectedVuln.cvss_score ?? '-' }}</el-descriptions-item>
          <el-descriptions-item label="匹配位置" :span="2">{{ selectedVuln.matched_at }}</el-descriptions-item>
          <el-descriptions-item label="标签" :span="2">
            <el-tag v-for="t in (selectedVuln.tags || [])" :key="t" size="small" class="tag-item">{{ t }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item v-if="selectedVuln.remediation" label="修复建议" :span="2">
            {{ selectedVuln.remediation }}
          </el-descriptions-item>
        </el-descriptions>

        <template v-if="selectedVuln.extracted_results?.length">
          <div class="detail-section-title">提取结果</div>
          <el-tag v-for="r in selectedVuln.extracted_results" :key="r" size="small" class="tag-item">{{ r }}</el-tag>
        </template>

        <template v-if="selectedVuln.references?.length">
          <div class="detail-section-title">参考链接</div>
          <div v-for="r in selectedVuln.references" :key="r" class="ref-link">
            <el-link :href="r" target="_blank" type="primary">{{ r }}</el-link>
          </div>
        </template>

        <template v-if="selectedVuln.curl_command">
          <div class="detail-section-title">cURL 命令</div>
          <pre class="code-block">{{ selectedVuln.curl_command }}</pre>
        </template>

        <template v-if="selectedVuln.request">
          <div class="detail-section-title">请求</div>
          <pre class="code-block">{{ selectedVuln.request }}</pre>
        </template>

        <template v-if="selectedVuln.response">
          <div class="detail-section-title">响应</div>
          <pre class="code-block">{{ selectedVuln.response }}</pre>
        </template>

        <!-- AI Analysis -->
        <div class="ai-analysis-section">
          <div class="detail-section-title">🤖 AI 智能分析</div>
          <div style="margin-bottom:10px">
            <el-button
              type="primary"
              size="small"
              :loading="aiLoading"
              @click="handleAiAnalysis"
            >
              {{ selectedVuln.ai_analysis ? '重新生成' : '生成分析' }}
            </el-button>
          </div>
          <template v-if="selectedVuln.ai_analysis">
            <div class="ai-block">
              <div class="ai-block-title">实际危害描述</div>
              <div class="ai-block-body">{{ selectedVuln.ai_analysis.impact }}</div>
            </div>
            <div class="ai-block">
              <div class="ai-block-title">修复建议</div>
              <div class="ai-block-body">{{ selectedVuln.ai_analysis.remediation }}</div>
            </div>
            <div class="ai-block">
              <div class="ai-block-title">严重级别说明</div>
              <div class="ai-block-body">{{ selectedVuln.ai_analysis.why_severity }}</div>
            </div>
          </template>
        </div>
      </div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { Download, Refresh, ArrowDown } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getVulnerabilities, getVulnSummary, getVulnerability, updateVulnStatus, exportVulnerabilities, getProjects, downloadBlob, analyzeVulnerability } from '@/api'
import { severityType, severityLabel, vulnStatusLabel, VULN_STATUS_OPTIONS, SEVERITY_CONFIG, formatDate } from '@/utils'

const loading = ref(false)
const vulns = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 50
const projects = ref([])
const summary = ref({})
const detailVisible = ref(false)
const selectedVuln = ref(null)
const aiLoading = ref(false)

const vulnStatusOptions = VULN_STATUS_OPTIONS

const filters = reactive({
  project_id: undefined,
  severity: [],
  status: undefined,
  cve_id: '',
  template_id: '',
})

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

const summaryCards = computed(() => {
  const bySev = summary.value.by_severity || {}
  const byStatus = summary.value.by_status || {}
  return [
    { sev: 'total', label: '总计', count: summary.value.total || 0, type: '' },
    { sev: 'open', label: '开放', count: byStatus.open || 0, type: 'danger' },
    ...SEVERITY_ORDER.filter(s => bySev[s]).map(s => ({
      sev: s,
      label: SEVERITY_CONFIG[s]?.label || s,
      count: bySev[s] || 0,
      type: SEVERITY_CONFIG[s]?.type || 'info',
    })),
  ]
})

async function loadVulns() {
  loading.value = true
  try {
    const params = { skip: (page.value - 1) * pageSize, limit: pageSize }
    if (filters.project_id) params.project_id = filters.project_id
    if (filters.severity?.length) params.severity = filters.severity
    if (filters.status) params.status = filters.status
    if (filters.cve_id) params.cve_id = filters.cve_id
    if (filters.template_id) params.template_id = filters.template_id

    const res = await getVulnerabilities(params)
    vulns.value = res.items || []
    total.value = res.total || 0
  } finally {
    loading.value = false
  }
}

async function loadSummary() {
  const params = {}
  if (filters.project_id) params.project_id = filters.project_id
  summary.value = await getVulnSummary(params)
}

function reset() {
  Object.assign(filters, { project_id: undefined, severity: [], status: undefined, cve_id: '', template_id: '' })
  page.value = 1
  loadVulns()
  loadSummary()
}

async function openDetail(row) {
  detailVisible.value = true
  selectedVuln.value = null
  const detail = await getVulnerability(row.id)
  selectedVuln.value = detail
}

async function updateStatus(row) {
  try {
    await updateVulnStatus(row.id, row.status)
    ElMessage.success('状态已更新')
  } catch {
    // handled
  }
}

async function handleAiAnalysis() {
  if (!selectedVuln.value) return
  aiLoading.value = true
  try {
    const result = await analyzeVulnerability(selectedVuln.value.id)
    selectedVuln.value = { ...selectedVuln.value, ai_analysis: result }
    ElMessage.success('AI 分析完成')
  } catch (err) {
    const status = err.response?.status
    const detail = err.response?.data?.detail || err.message || 'AI 分析失败'
    if (status === 400) {
      ElMessage.warning('请先在系统设置中配置 Claude API Key')
    } else {
      ElMessage.error(typeof detail === 'string' ? detail : JSON.stringify(detail))
    }
  } finally {
    aiLoading.value = false
  }
}

async function handleExport(format) {
  try {
    const params = { format }
    if (filters.project_id) params.project_id = filters.project_id
    if (filters.severity?.length) params.severity = filters.severity
    if (filters.status) params.status = filters.status

    const res = await exportVulnerabilities(params)
    const ext = { json: 'json', csv: 'csv', sarif: 'sarif.json' }[format]
    if (format === 'csv') {
      downloadBlob(res, `vulnerabilities.${ext}`)
    } else {
      downloadBlob(JSON.stringify(res, null, 2), `vulnerabilities.${ext}`)
    }
    ElMessage.success('导出成功')
  } catch {
    ElMessage.error('导出失败')
  }
}

onMounted(async () => {
  const res = await getProjects({ limit: 200 })
  projects.value = res.items || []
  loadVulns()
  loadSummary()
})
</script>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.page-header h2 { margin: 0; font-size: 22px; font-weight: 600; }
.header-actions { display: flex; gap: 8px; }

.summary-row { margin-bottom: 12px; }

.summary-card { }
.summary-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.summary-tag { }
.summary-count {
  font-size: 22px;
  font-weight: 700;
  color: #303133;
}

:deep(.el-table tr) { cursor: pointer; }

.pagination-bar {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}

.detail-content { padding: 4px; }

.detail-section-title {
  font-weight: 600;
  color: #303133;
  margin: 16px 0 8px;
  font-size: 14px;
}

.tag-item { margin: 2px; }

.ref-link { margin-bottom: 4px; font-size: 13px; }

.code-block {
  background: #1a1a2e;
  color: #b0bec5;
  padding: 12px;
  border-radius: 6px;
  font-size: 12px;
  font-family: monospace;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 300px;
  overflow-y: auto;
}

.ai-analysis-section {
  margin-top: 20px;
  border-top: 1px solid #ebeef5;
  padding-top: 12px;
}

.ai-block {
  margin-bottom: 14px;
  background: #f5f7fa;
  border-radius: 6px;
  padding: 10px 14px;
}

.ai-block-title {
  font-weight: 600;
  font-size: 13px;
  color: #303133;
  margin-bottom: 6px;
}

.ai-block-body {
  font-size: 13px;
  color: #606266;
  line-height: 1.7;
  white-space: pre-wrap;
}
</style>
