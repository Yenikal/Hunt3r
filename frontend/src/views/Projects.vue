<template>
  <div class="page">
    <div class="page-header">
      <h2>项目管理</h2>
      <el-button type="primary" :icon="Plus" @click="openCreate">新建项目</el-button>
    </div>

    <el-card shadow="never">
      <el-table :data="projects" v-loading="loading" stripe>
        <el-table-column label="ID" prop="id" width="70" />
        <el-table-column label="项目名称" prop="name" min-width="160">
          <template #default="{ row }">
            <el-button link type="primary" @click="viewScans(row)">{{ row.name }}</el-button>
          </template>
        </el-table-column>
        <el-table-column label="描述" prop="description" min-width="180" show-overflow-tooltip />
        <el-table-column label="扫描范围" min-width="200">
          <template #default="{ row }">
            <el-tag v-for="cidr in (row.scope_cidrs || [])" :key="cidr" size="small" class="cidr-tag">
              {{ cidr }}
            </el-tag>
            <span v-if="!row.scope_cidrs?.length" class="text-muted">不限</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="90">
          <template #default="{ row }">
            <el-tag :type="row.is_active ? 'success' : 'info'" size="small">
              {{ row.is_active ? '活跃' : '已停用' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="160">
          <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="viewScans(row)">扫描</el-button>
            <el-button link type="primary" size="small" @click="openEdit(row)">编辑</el-button>
            <el-popconfirm
              title="确定停用该项目吗？"
              @confirm="handleDelete(row)"
              confirm-button-text="确定"
              cancel-button-text="取消"
            >
              <template #reference>
                <el-button link type="danger" size="small" :disabled="!row.is_active">停用</el-button>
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
          @current-change="loadProjects"
          background
        />
      </div>
    </el-card>

    <!-- Create/Edit Dialog -->
    <el-dialog v-model="dialogVisible" :title="editId ? '编辑项目' : '新建项目'" width="560px" @close="resetForm">
      <el-form :model="form" :rules="rules" ref="formRef" label-width="100px">
        <el-form-item label="项目名称" prop="name">
          <el-input v-model="form.name" placeholder="例：内网资产扫描" />
        </el-form-item>
        <el-form-item label="描述" prop="description">
          <el-input v-model="form.description" type="textarea" :rows="2" placeholder="可选描述" />
        </el-form-item>
        <el-form-item label="扫描范围 CIDR" prop="scope_cidrs">
          <div class="cidr-input-wrap">
            <el-input
              v-model="cidrInput"
              placeholder="例：192.168.1.0/24（回车添加）"
              @keydown.enter.prevent="addCidr"
            />
            <el-button @click="addCidr">添加</el-button>
          </div>
          <div class="cidr-tags" v-if="form.scope_cidrs.length">
            <el-tag
              v-for="cidr in form.scope_cidrs"
              :key="cidr"
              closable
              @close="removeCidr(cidr)"
              size="small"
              class="cidr-tag"
            >
              {{ cidr }}
            </el-tag>
          </div>
          <div class="form-hint">留空表示不限制扫描范围</div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" @click="handleSubmit" :loading="submitting">
          {{ editId ? '保存' : '创建' }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Plus } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getProjects, createProject, updateProject, deleteProject } from '@/api'
import { formatDate } from '@/utils'

const router = useRouter()
const loading = ref(false)
const projects = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = 20

const dialogVisible = ref(false)
const editId = ref(null)
const submitting = ref(false)
const formRef = ref()
const cidrInput = ref('')

const form = reactive({
  name: '',
  description: '',
  scope_cidrs: [],
  scope_domains: [],
})

const rules = {
  name: [{ required: true, message: '请输入项目名称', trigger: 'blur' }],
}

async function loadProjects() {
  loading.value = true
  try {
    const res = await getProjects({ skip: (page.value - 1) * pageSize, limit: pageSize })
    projects.value = res.items || []
    total.value = res.total || 0
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editId.value = null
  resetForm()
  dialogVisible.value = true
}

function openEdit(row) {
  editId.value = row.id
  form.name = row.name
  form.description = row.description || ''
  form.scope_cidrs = [...(row.scope_cidrs || [])]
  dialogVisible.value = true
}

function resetForm() {
  editId.value = null
  form.name = ''
  form.description = ''
  form.scope_cidrs = []
  cidrInput.value = ''
  formRef.value?.clearValidate()
}

function addCidr() {
  const v = cidrInput.value.trim()
  if (v && !form.scope_cidrs.includes(v)) {
    form.scope_cidrs.push(v)
    cidrInput.value = ''
  }
}

function removeCidr(cidr) {
  form.scope_cidrs = form.scope_cidrs.filter(c => c !== cidr)
}

async function handleSubmit() {
  await formRef.value.validate()
  submitting.value = true
  try {
    const payload = {
      name: form.name,
      description: form.description || null,
      scope_cidrs: form.scope_cidrs,
    }
    if (editId.value) {
      await updateProject(editId.value, payload)
      ElMessage.success('项目已更新')
    } else {
      await createProject(payload)
      ElMessage.success('项目已创建')
    }
    dialogVisible.value = false
    loadProjects()
  } finally {
    submitting.value = false
  }
}

async function handleDelete(row) {
  await deleteProject(row.id)
  ElMessage.success('项目已停用')
  loadProjects()
}

function viewScans(row) {
  router.push({ path: '/scans', query: { project_id: row.id } })
}

onMounted(loadProjects)
</script>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.page-header h2 { margin: 0; font-size: 22px; font-weight: 600; }

.pagination-bar {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}

.cidr-tag { margin: 2px 4px 2px 0; }
.text-muted { color: #c0c4cc; font-size: 12px; }

.cidr-input-wrap {
  display: flex;
  gap: 8px;
  width: 100%;
}

.cidr-tags { margin-top: 8px; }

.form-hint {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}
</style>
