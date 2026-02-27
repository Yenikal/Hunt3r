<template>
  <div class="page">
    <div class="page-header">
      <h2>Web爬取结果</h2>
    </div>

    <!-- Summary cards -->
    <el-row :gutter="12" class="summary-row" v-if="summary.total !== undefined">
      <el-col :span="4">
        <el-card shadow="never" :body-style="{ padding: '14px' }">
          <div class="summary-inner">
            <el-tag size="large">总计</el-tag>
            <div class="summary-count">{{ summary.total || 0 }}</div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="never" :body-style="{ padding: '14px' }">
          <div class="summary-inner">
            <el-tag size="large" type="warning">文件泄露</el-tag>
            <div class="summary-count">{{ summary.file_count || 0 }}</div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="never" :body-style="{ padding: '14px' }">
          <div class="summary-inner">
            <el-tag size="large" type="danger">信息泄露</el-tag>
            <div class="summary-count">{{ summary.pii_count || 0 }}</div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="4" v-for="(cnt, sev) in summary.by_severity" :key="sev">
        <el-card shadow="never" :body-style="{ padding: '14px' }">
          <div class="summary-inner">
            <el-tag :type="severityType(sev)" size="large">{{ severityLabel(sev) }}</el-tag>
            <div class="summary-count">{{ cnt }}</div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Filters -->
    <el-card shadow="never" class="filter-card">
      <el-form inline>
        <el-form-item label="项目">
          <el-select v-model="filters.project_id" placeholder="全部" clearable style="width:170px" @change="onFilterChange">
            <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描">
          <el-select v-model="filters.scan_id" placeholder="全部" clearable style="width:120px" @change="onFilterChange">
            <el-option v-for="s in webCrawlScans" :key="s.id" :value="s.id" :label="`#${s.id}`" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="filters.finding_type" placeholder="全部" clearable style="width:120px" @change="onFilterChange">
            <el-option value="file_exposure" label="文件泄露" />
            <el-option value="pii_leak" label="信息泄露" />
          </el-select>
        </el-form-item>
        <el-form-item label="级别">
          <el-select v-model="filters.severity" placeholder="全部" clearable style="width:100px" @change="onFilterChange">
            <el-option value="high" label="高危" />
            <el-option value="medium" label="中危" />
            <el-option value="low" label="低危" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="filters.status" placeholder="全部" clearable style="width:100px" @change="onFilterChange">
            <el-option v-for="s in WEB_FINDING_STATUS_OPTIONS" :key="s.value" :value="s.value" :label="s.label" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button :icon="Refresh" @click="reset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Table -->
    <el-card shadow="never" style="margin-top:12px">
      <el-table :data="findings" v-loading="loading" stripe @row-click="openDetail">
        <el-table-column label="类型" width="90">
          <template #default="{ row }">
            <el-tag :type="row.finding_type === 'file_exposure' ? 'warning' : 'danger'" size="small">
              {{ webFindingTypeLabel(row.finding_type) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small" effect="dark">
              {{ severityLabel(row.severity) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="URL" min-width="260" show-overflow-tooltip>
          <template #default="{ row }">
            <el-link :href="row.url" target="_blank" type="primary" @click.stop>{{ row.url }}</el-link>
          </template>
        </el-table-column>
        <el-table-column label="文件名/来源页" min-width="180" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.file_name">{{ row.file_name }}</span>
            <span v-else-if="row.page_url" class="muted">{{ row.page_url }}</span>
            <span v-else class="muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="PII类型" min-width="140" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tag v-for="t in (row.pii_types || [])" :key="t" size="small" class="tag-item">{{ t }}</el-tag>
            <span v-if="!row.pii_types?.length" class="muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="130" @click.stop>
          <template #default="{ row }">
            <el-select v-model="row.status" size="small" @change="updateStatus(row)" @click.stop>
              <el-option v-for="s in WEB_FINDING_STATUS_OPTIONS" :key="s.value" :value="s.value" :label="s.label" />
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
          @current-change="load"
          background
        />
      </div>
    </el-card>

    <!-- Detail Drawer -->
    <el-drawer v-model="detailVisible" title="发现详情" size="600px" direction="rtl">
      <div v-if="selected" class="detail-content">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="类型">
            <el-tag :type="selected.finding_type === 'file_exposure' ? 'warning' : 'danger'" size="small">
              {{ webFindingTypeLabel(selected.finding_type) }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="级别">
            <el-tag :type="severityType(selected.severity)" effect="dark" size="small">
              {{ severityLabel(selected.severity) }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">{{ webFindingStatusLabel(selected.status) }}</el-descriptions-item>
          <el-descriptions-item label="扫描 ID">{{ selected.scan_id }}</el-descriptions-item>
          <el-descriptions-item label="资源 URL" :span="2">
            <el-link :href="selected.url" target="_blank" type="primary">{{ selected.url }}</el-link>
          </el-descriptions-item>
          <el-descriptions-item v-if="selected.page_url" label="来源页面" :span="2">
            <el-link :href="selected.page_url" target="_blank" type="primary">{{ selected.page_url }}</el-link>
          </el-descriptions-item>
          <el-descriptions-item v-if="selected.file_name" label="文件名" :span="2">{{ selected.file_name }}</el-descriptions-item>
          <el-descriptions-item v-if="selected.file_type" label="文件类型">{{ selected.file_type }}</el-descriptions-item>
          <el-descriptions-item label="发现时间">{{ formatDate(selected.created_at) }}</el-descriptions-item>
        </el-descriptions>

        <template v-if="selected.pii_types?.length">
          <div class="detail-section-title">检测到的 PII 类型</div>
          <el-tag v-for="t in selected.pii_types" :key="t" size="small" class="tag-item">{{ t }}</el-tag>
        </template>

        <template v-if="selected.pii_samples && Object.keys(selected.pii_samples).length">
          <div class="detail-section-title">PII 样例</div>
          <div v-for="(samples, ptype) in selected.pii_samples" :key="ptype" class="pii-group">
            <div class="pii-type-label">{{ ptype }}</div>
            <div v-for="s in samples" :key="s" class="pii-sample">{{ s }}</div>
          </div>
        </template>
      </div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { Refresh } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getWebFindings, getWebFindingsSummary, getWebFinding, updateWebFindingStatus, getProjects, getScans } from '@/api'
import { severityType, severityLabel, formatDate, WEB_FINDING_STATUS_OPTIONS, webFindingTypeLabel, webFindingStatusLabel } from '@/utils'

const route = useRoute()

const loading = ref(false)
const findings = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 50
const projects = ref([])
const webCrawlScans = ref([])
const summary = ref({})
const detailVisible = ref(false)
const selected = ref(null)

const filters = reactive({
  project_id: route.query.project_id ? Number(route.query.project_id) : undefined,
  scan_id: route.query.scan_id ? Number(route.query.scan_id) : undefined,
  finding_type: undefined,
  severity: undefined,
  status: undefined,
})

async function load() {
  loading.value = true
  try {
    const params = { skip: (page.value - 1) * pageSize, limit: pageSize }
    if (filters.project_id) params.project_id = filters.project_id
    if (filters.scan_id) params.scan_id = filters.scan_id
    if (filters.finding_type) params.finding_type = filters.finding_type
    if (filters.severity) params.severity = filters.severity
    if (filters.status) params.status = filters.status
    const res = await getWebFindings(params)
    findings.value = res.items || []
    total.value = res.total || 0
  } finally {
    loading.value = false
  }
}

async function loadSummary() {
  const params = {}
  if (filters.project_id) params.project_id = filters.project_id
  if (filters.scan_id) params.scan_id = filters.scan_id
  summary.value = await getWebFindingsSummary(params)
}

function onFilterChange() {
  page.value = 1
  load()
  loadSummary()
}

function reset() {
  Object.assign(filters, { project_id: undefined, scan_id: undefined, finding_type: undefined, severity: undefined, status: undefined })
  page.value = 1
  load()
  loadSummary()
}

async function openDetail(row) {
  detailVisible.value = true
  selected.value = null
  selected.value = await getWebFinding(row.id)
}

async function updateStatus(row) {
  try {
    await updateWebFindingStatus(row.id, row.status)
    ElMessage.success('状态已更新')
  } catch {
    // handled globally
  }
}

onMounted(async () => {
  const [projRes, scanRes] = await Promise.all([
    getProjects({ limit: 200 }),
    getScans({ limit: 200 }),
  ])
  projects.value = projRes.items || []
  webCrawlScans.value = (Array.isArray(scanRes) ? scanRes : []).filter(s => s.scan_type === 'web_crawl')
  load()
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

.summary-row { margin-bottom: 12px; }

.summary-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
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

.muted { color: #c0c4cc; font-size: 12px; }

.tag-item { margin: 2px; }

.detail-content { padding: 4px; }

.detail-section-title {
  font-weight: 600;
  color: #303133;
  margin: 16px 0 8px;
  font-size: 14px;
}

.pii-group {
  margin-bottom: 12px;
}

.pii-type-label {
  font-size: 12px;
  font-weight: 600;
  color: #606266;
  margin-bottom: 4px;
}

.pii-sample {
  background: #f4f4f5;
  border-radius: 4px;
  padding: 4px 8px;
  font-size: 13px;
  font-family: monospace;
  margin-bottom: 3px;
  color: #303133;
}
</style>
