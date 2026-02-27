<template>
  <div class="page">
    <div class="page-header">
      <h2>扫描任务</h2>
      <el-button type="primary" :icon="Plus" @click="openCreate">新建扫描</el-button>
    </div>

    <!-- Filters -->
    <el-card shadow="never" class="filter-card">
      <el-form inline>
        <el-form-item label="项目">
          <el-select v-model="filters.project_id" placeholder="全部" clearable style="width:180px" @change="loadScans">
            <el-option v-for="p in allProjects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="filters.status" placeholder="全部" clearable style="width:140px" @change="loadScans">
            <el-option v-for="s in statusOptions" :key="s.value" :value="s.value" :label="s.label" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="filters.scan_type" placeholder="全部" clearable style="width:130px" @change="loadScans">
            <el-option value="discovery" label="资产发现" />
            <el-option value="vuln_scan" label="漏洞扫描" />
            <el-option value="full" label="全量扫描" />
            <el-option value="web_crawl" label="Web爬取" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button :icon="Refresh" @click="loadScans">刷新</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Table -->
    <el-card shadow="never" style="margin-top:12px">
      <el-table :data="scans" v-loading="loading" stripe @row-click="goDetail">
        <el-table-column label="ID" prop="id" width="70" />
        <el-table-column label="类型" width="100">
          <template #default="{ row }">{{ SCAN_TYPE_LABELS[row.scan_type] }}</template>
        </el-table-column>
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">
              {{ statusLabel(row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="资产" prop="assets_discovered" width="70" align="center" />
        <el-table-column label="漏洞" prop="vulns_found" width="70" align="center" />
        <el-table-column label="开始时间" min-width="160">
          <template #default="{ row }">{{ formatDate(row.started_at) }}</template>
        </el-table-column>
        <el-table-column label="完成时间" min-width="160">
          <template #default="{ row }">{{ formatDate(row.completed_at) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="160">
          <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right" @click.stop>
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click.stop="goDetail(row)">详情</el-button>
            <el-button
              link type="warning" size="small"
              v-if="isActive(row.status)"
              @click.stop="handleCancel(row)"
            >取消</el-button>
            <el-button
              link type="primary" size="small"
              v-if="isTerminal(row.status)"
              @click.stop="handleRerun(row)"
            >重跑</el-button>
            <el-popconfirm
              v-if="isTerminal(row.status)"
              title="确定删除该扫描吗？"
              @confirm="handleDelete(row)"
              confirm-button-text="确定"
              cancel-button-text="取消"
            >
              <template #reference>
                <el-button link type="danger" size="small" @click.stop>删除</el-button>
              </template>
            </el-popconfirm>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination-bar">
        <el-pagination
          v-model:current-page="page"
          :page-size="pageSize"
          :total="total"
          layout="total, prev, pager, next"
          @current-change="loadScans"
          background
        />
      </div>
    </el-card>

    <!-- Create Scan Dialog -->
    <el-dialog v-model="createVisible" title="新建扫描任务" width="600px" @close="resetCreate">
      <el-form :model="createForm" :rules="createRules" ref="createFormRef" label-width="100px">
        <el-form-item label="项目" prop="project_id">
          <el-select v-model="createForm.project_id" placeholder="选择项目" style="width:100%">
            <el-option v-for="p in activeProjects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描类型" prop="scan_type">
          <el-radio-group v-model="createForm.scan_type">
            <el-radio-button value="discovery">资产发现</el-radio-button>
            <el-radio-button value="vuln_scan">漏洞扫描</el-radio-button>
            <el-radio-button value="full">全量扫描</el-radio-button>
            <el-radio-button value="web_crawl">Web爬取</el-radio-button>
          </el-radio-group>
          <div class="form-hint">{{ scanTypeHint }}</div>
        </el-form-item>
        <el-form-item label="扫描目标" prop="targets">
          <el-input
            v-if="createForm.scan_type !== 'web_crawl'"
            v-model="createForm.targetsText"
            type="textarea"
            :rows="4"
            placeholder="每行一个目标，支持 IP、CIDR、IP:Port&#10;例：192.168.3.0/24&#10;192.168.3.100&#10;192.168.3.173:8080"
          />
          <el-input
            v-else
            v-model="createForm.targetsText"
            type="textarea"
            :rows="4"
            placeholder="每行一个 URL&#10;例：http://192.168.3.10&#10;https://example.com"
          />
          <div class="form-hint" v-if="createForm.scan_type !== 'web_crawl'">支持 CIDR 段、单个 IP、IP:Port 格式</div>
          <div class="form-hint" v-else>输入以 http:// 或 https:// 开头的 URL</div>
        </el-form-item>
        <el-form-item label="漏洞严重级别" v-if="needsNuclei">
          <el-checkbox-group v-model="createForm.nuclei_severity">
            <el-checkbox value="critical" label="严重" />
            <el-checkbox value="high" label="高危" />
            <el-checkbox value="medium" label="中危" />
            <el-checkbox value="low" label="低危" />
            <el-checkbox value="info" label="信息" />
          </el-checkbox-group>
          <div class="form-hint">留空表示扫描所有级别</div>
        </el-form-item>
        <el-form-item label="模板标签" v-if="needsNuclei">
          <el-input v-model="createForm.nuclei_tags_text" placeholder="例：cve,rce （逗号分隔，留空表示全部）" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" @click="handleCreate" :loading="submitting">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { Plus, Refresh } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getScans, createScan, cancelScan, rerunScan, deleteScan, getProjects } from '@/api'
import { statusType, statusLabel, SCAN_TYPE_LABELS, ACTIVE_STATUSES, TERMINAL_STATUSES, formatDate, parseTargets } from '@/utils'

const router = useRouter()
const route = useRoute()

const loading = ref(false)
const scans = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 20
const allProjects = ref([])

const filters = reactive({
  project_id: route.query.project_id ? Number(route.query.project_id) : undefined,
  status: undefined,
  scan_type: undefined,
})

const statusOptions = [
  { value: 'pending', label: '等待中' },
  { value: 'running', label: '运行中' },
  { value: 'discovery_complete', label: '发现完成' },
  { value: 'vuln_scanning', label: '漏洞扫描中' },
  { value: 'completed', label: '已完成' },
  { value: 'failed', label: '失败' },
  { value: 'cancelled', label: '已取消' },
]

const isActive = (s) => ACTIVE_STATUSES.has(s)
const isTerminal = (s) => TERMINAL_STATUSES.has(s)

async function loadScans() {
  loading.value = true
  try {
    const params = {
      skip: (page.value - 1) * pageSize,
      limit: pageSize,
    }
    if (filters.project_id) params.project_id = filters.project_id
    if (filters.status) params.status = filters.status
    if (filters.scan_type) params.scan_type = filters.scan_type

    const res = await getScans(params)
    scans.value = Array.isArray(res) ? res : []
    total.value = scans.value.length >= pageSize ? page.value * pageSize + 1 : (page.value - 1) * pageSize + scans.value.length
  } finally {
    loading.value = false
  }
}

function goDetail(row) {
  router.push(`/scans/${row.id}`)
}

async function handleCancel(row) {
  await cancelScan(row.id)
  ElMessage.success('取消请求已发送')
  loadScans()
}

async function handleRerun(row) {
  const res = await rerunScan(row.id)
  ElMessage.success(`已重新提交为扫描 #${res.id}`)
  loadScans()
}

async function handleDelete(row) {
  await deleteScan(row.id)
  ElMessage.success('扫描已删除')
  loadScans()
}

// --- Create form ---
const createVisible = ref(false)
const submitting = ref(false)
const createFormRef = ref()
const activeProjects = computed(() => allProjects.value.filter(p => p.is_active))

const createForm = reactive({
  project_id: '',
  scan_type: 'full',
  targetsText: '',
  nuclei_severity: [],
  nuclei_tags_text: '',
})

const createRules = {
  project_id: [{ required: true, message: '请选择项目', trigger: 'change' }],
  targetsText: [{ required: true, message: '请输入扫描目标', trigger: 'blur' }],
}

const needsNuclei = computed(() => ['vuln_scan', 'full'].includes(createForm.scan_type))

const scanTypeHint = computed(() => ({
  discovery: '使用 gogo 发现内网资产和开放端口',
  vuln_scan: '使用 nuclei 对指定目标进行漏洞扫描',
  full: '先发现资产，再对发现的资产进行漏洞扫描',
  web_crawl: '爬取 Web 站点，检测文件泄露和敏感信息暴露',
})[createForm.scan_type])

function openCreate() {
  resetCreate()
  if (filters.project_id) createForm.project_id = filters.project_id
  createVisible.value = true
}

function resetCreate() {
  createForm.project_id = ''
  createForm.scan_type = 'full'
  createForm.targetsText = ''
  createForm.nuclei_severity = []
  createForm.nuclei_tags_text = ''
  createFormRef.value?.clearValidate()
}

async function handleCreate() {
  await createFormRef.value.validate()
  const targets = parseTargets(createForm.targetsText)
  if (!targets.length) {
    ElMessage.error('请至少输入一个有效目标')
    return
  }
  submitting.value = true
  try {
    const payload = {
      project_id: createForm.project_id,
      scan_type: createForm.scan_type,
      targets,
    }
    if (needsNuclei.value) {
      if (createForm.nuclei_severity.length) payload.nuclei_severity = createForm.nuclei_severity
      if (createForm.nuclei_tags_text.trim()) {
        payload.nuclei_tags = createForm.nuclei_tags_text.split(',').map(t => t.trim()).filter(Boolean)
      }
    }
    const res = await createScan(payload)
    ElMessage.success(`扫描 #${res.id} 已创建`)
    createVisible.value = false
    router.push(`/scans/${res.id}`)
  } finally {
    submitting.value = false
  }
}

async function loadProjectList() {
  const res = await getProjects({ limit: 200 })
  allProjects.value = res.items || []
}

onMounted(() => {
  loadScans()
  loadProjectList()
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

.filter-card { }

:deep(.el-table tr) { cursor: pointer; }

.pagination-bar {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}

.form-hint {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}
</style>
