<template>
  <div class="page">
    <div class="page-header">
      <h2>资产管理</h2>
      <div class="header-actions">
        <el-dropdown @command="handleExport">
          <el-button :icon="Download">导出<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="json">导出 JSON</el-dropdown-item>
              <el-dropdown-item command="csv">导出 CSV</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </div>

    <!-- Filters -->
    <el-card shadow="never" class="filter-card">
      <el-form inline>
        <el-form-item label="项目">
          <el-select v-model="filters.project_id" placeholder="全部" clearable style="width:180px" @change="loadAssets">
            <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="IP">
          <el-input v-model="filters.ip" placeholder="IP 搜索" clearable style="width:160px" @change="loadAssets" />
        </el-form-item>
        <el-form-item label="端口">
          <el-input-number v-model="filters.port" :min="1" :max="65535" :controls="false" placeholder="端口" style="width:100px" @change="loadAssets" />
        </el-form-item>
        <el-form-item label="服务">
          <el-input v-model="filters.service_name" placeholder="服务名" clearable style="width:130px" @change="loadAssets" />
        </el-form-item>
        <el-form-item label="有漏洞">
          <el-select v-model="filters.has_vulnerabilities" placeholder="全部" clearable style="width:100px" @change="loadAssets">
            <el-option :value="true" label="是" />
            <el-option :value="false" label="否" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button :icon="Refresh" @click="reset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Table -->
    <el-card shadow="never" style="margin-top:12px">
      <el-table :data="assets" v-loading="loading" stripe @row-click="goDetail">
        <el-table-column label="IP" prop="ip" width="140">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="goDetail(row)">{{ row.ip }}</el-button>
          </template>
        </el-table-column>
        <el-table-column label="主机名" prop="hostname" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">{{ row.hostname || '-' }}</template>
        </el-table-column>
        <el-table-column label="OS" prop="os_guess" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.os_guess || '-' }}</template>
        </el-table-column>
        <el-table-column label="存活" width="70" align="center">
          <template #default="{ row }">
            <el-tag :type="row.is_alive ? 'success' : 'danger'" size="small">
              {{ row.is_alive ? '是' : '否' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="最后发现" min-width="160">
          <template #default="{ row }">{{ formatDate(row.last_seen_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="80" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click.stop="goDetail(row)">详情</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination-bar">
        <el-pagination
          v-model:current-page="page"
          :page-size="pageSize"
          :total="total"
          layout="total, prev, pager, next"
          @current-change="loadAssets"
          background
        />
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Download, Refresh, ArrowDown } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getAssets, exportAssets, getProjects, downloadBlob } from '@/api'
import { formatDate } from '@/utils'

const router = useRouter()
const loading = ref(false)
const assets = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 50
const projects = ref([])

const filters = reactive({
  project_id: undefined,
  ip: '',
  port: undefined,
  service_name: '',
  has_vulnerabilities: undefined,
})

async function loadAssets() {
  loading.value = true
  try {
    const params = { skip: (page.value - 1) * pageSize, limit: pageSize }
    if (filters.project_id) params.project_id = filters.project_id
    if (filters.ip) params.ip = filters.ip
    if (filters.port) params.port = filters.port
    if (filters.service_name) params.service_name = filters.service_name
    if (filters.has_vulnerabilities !== undefined && filters.has_vulnerabilities !== null)
      params.has_vulnerabilities = filters.has_vulnerabilities

    const res = await getAssets(params)
    assets.value = res.items || []
    total.value = res.total || 0
  } finally {
    loading.value = false
  }
}

function reset() {
  Object.assign(filters, { project_id: undefined, ip: '', port: undefined, service_name: '', has_vulnerabilities: undefined })
  page.value = 1
  loadAssets()
}

async function handleExport(format) {
  try {
    const params = { format }
    if (filters.project_id) params.project_id = filters.project_id
    const res = await exportAssets(params)
    if (format === 'csv') {
      downloadBlob(res, 'assets.csv')
    } else {
      downloadBlob(JSON.stringify(res, null, 2), 'assets.json')
    }
    ElMessage.success('导出成功')
  } catch {
    ElMessage.error('导出失败')
  }
}

function goDetail(row) {
  router.push(`/assets/${row.id}`)
}

onMounted(async () => {
  const res = await getProjects({ limit: 200 })
  projects.value = res.items || []
  loadAssets()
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

:deep(.el-table tr) { cursor: pointer; }

.pagination-bar {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}
</style>
