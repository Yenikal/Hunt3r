<template>
  <div class="page">
    <div class="page-header">
      <h2>模板管理</h2>
      <div class="header-actions">
        <el-button :icon="Upload" @click="uploadVisible = true">上传自定义模板</el-button>
        <el-button :icon="Refresh" @click="handleReindex" :loading="reindexing">重建索引</el-button>
      </div>
    </div>

    <!-- Filters -->
    <el-card shadow="never" class="filter-card">
      <el-form inline>
        <el-form-item label="搜索">
          <el-input v-model="filters.search" placeholder="名称/ID/描述" clearable style="width:220px" @input="debouncedLoad" />
        </el-form-item>
        <el-form-item label="严重级别">
          <el-select v-model="filters.severity" placeholder="全部" clearable style="width:120px" @change="loadTemplates">
            <el-option value="critical" label="严重" />
            <el-option value="high" label="高危" />
            <el-option value="medium" label="中危" />
            <el-option value="low" label="低危" />
            <el-option value="info" label="信息" />
          </el-select>
        </el-form-item>
        <el-form-item label="来源">
          <el-select v-model="filters.source" placeholder="全部" clearable style="width:120px" @change="loadTemplates">
            <el-option value="community" label="社区" />
            <el-option value="custom" label="自定义" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button :icon="RefreshRight" @click="reset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Table -->
    <el-card shadow="never" style="margin-top:12px">
      <el-table :data="templates" v-loading="loading" stripe size="small">
        <el-table-column label="严重级别" width="90">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small" effect="dark">
              {{ severityLabel(row.severity) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="来源" width="80">
          <template #default="{ row }">
            <el-tag :type="row.source === 'custom' ? 'warning' : 'info'" size="small">
              {{ row.source === 'custom' ? '自定义' : '社区' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="模板 ID" prop="template_id" min-width="220" show-overflow-tooltip />
        <el-table-column label="名称" prop="name" min-width="200" show-overflow-tooltip />
        <el-table-column label="描述" prop="description" min-width="260" show-overflow-tooltip>
          <template #default="{ row }">{{ row.description || '-' }}</template>
        </el-table-column>
        <el-table-column label="CVE" prop="cve_id" width="140">
          <template #default="{ row }">{{ row.cve_id || '-' }}</template>
        </el-table-column>
        <el-table-column label="标签" min-width="180">
          <template #default="{ row }">
            <el-tag v-for="t in (row.tags || []).slice(0, 4)" :key="t" size="small" class="tag-item">{{ t }}</el-tag>
            <span v-if="(row.tags || []).length > 4" class="more-tags">+{{ row.tags.length - 4 }}</span>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination-bar">
        <el-pagination
          v-model:current-page="page"
          :page-size="pageSize"
          :total="total"
          layout="total, prev, pager, next"
          @current-change="loadTemplates"
          background
        />
      </div>
    </el-card>

    <!-- Upload Dialog -->
    <el-dialog v-model="uploadVisible" title="上传自定义 Nuclei 模板" width="480px">
      <el-upload
        drag
        accept=".yaml,.yml"
        :before-upload="handleUpload"
        :show-file-list="false"
      >
        <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
        <div class="el-upload__text">拖拽 YAML 文件到此处，或 <em>点击上传</em></div>
        <template #tip>
          <div class="upload-tip">仅支持 .yaml / .yml 格式的 Nuclei 模板文件</div>
        </template>
      </el-upload>
      <template #footer>
        <el-button @click="uploadVisible = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { Upload, Refresh, RefreshRight, UploadFilled } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getTemplates, uploadTemplate, reindexTemplates } from '@/api'
import { severityType, severityLabel } from '@/utils'

const loading = ref(false)
const reindexing = ref(false)
const templates = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 50
const uploadVisible = ref(false)

const filters = reactive({
  search: '',
  severity: undefined,
  source: undefined,
})

let searchTimer = null

function debouncedLoad() {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(loadTemplates, 400)
}

async function loadTemplates() {
  loading.value = true
  try {
    const params = { skip: (page.value - 1) * pageSize, limit: pageSize }
    if (filters.search) params.search = filters.search
    if (filters.severity) params.severity = filters.severity
    if (filters.source) params.source = filters.source

    const res = await getTemplates(params)
    templates.value = res.items || []
    total.value = res.total || 0
  } finally {
    loading.value = false
  }
}

function reset() {
  Object.assign(filters, { search: '', severity: undefined, source: undefined })
  page.value = 1
  loadTemplates()
}

async function handleUpload(file) {
  try {
    const res = await uploadTemplate(file)
    ElMessage.success(`模板已上传: ${res.message}`)
    uploadVisible.value = false
    loadTemplates()
  } catch {
    // handled
  }
  return false  // prevent default upload
}

async function handleReindex() {
  reindexing.value = true
  try {
    await reindexTemplates()
    ElMessage.success('模板重建索引已触发，稍后刷新查看结果')
    setTimeout(loadTemplates, 3000)
  } finally {
    reindexing.value = false
  }
}

onMounted(loadTemplates)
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

.tag-item { margin: 1px; }

.more-tags {
  font-size: 11px;
  color: #909399;
  margin-left: 2px;
}

.pagination-bar {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}

.upload-tip {
  font-size: 12px;
  color: #909399;
  margin-top: 8px;
  text-align: center;
}
</style>
