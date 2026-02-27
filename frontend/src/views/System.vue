<template>
  <div class="page">
    <div class="page-header">
      <h2>系统状态</h2>
      <el-button :icon="Refresh" @click="loadAll" :loading="loading">刷新</el-button>
    </div>

    <!-- Health card -->
    <el-row :gutter="16" class="section">
      <el-col :span="12">
        <el-card shadow="never">
          <template #header>
            <span class="card-title">系统健康</span>
            <el-tag :type="health?.status === 'healthy' ? 'success' : 'danger'" style="float:right">
              {{ health?.status === 'healthy' ? '正常' : '异常' }}
            </el-tag>
          </template>
          <el-descriptions :column="1" border size="small" v-if="health">
            <el-descriptions-item label="版本">{{ health.version }}</el-descriptions-item>
            <el-descriptions-item label="数据库">
              <el-tag :type="health.database === 'connected' ? 'success' : 'danger'" size="small">
                {{ health.database === 'connected' ? '已连接' : '异常' }}
              </el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="gogo 二进制">
              <div class="binary-row">
                <el-tag :type="health.binaries?.gogo?.available ? 'success' : 'danger'" size="small">
                  {{ health.binaries?.gogo?.available ? '可用' : '不可用' }}
                </el-tag>
                <span class="binary-version">{{ cleanVersion(health.binaries?.gogo?.version) }}</span>
              </div>
            </el-descriptions-item>
            <el-descriptions-item label="nuclei 二进制">
              <div class="binary-row">
                <el-tag :type="health.binaries?.nuclei?.available ? 'success' : 'danger'" size="small">
                  {{ health.binaries?.nuclei?.available ? '可用' : '不可用' }}
                </el-tag>
                <span class="binary-version">{{ cleanVersion(health.binaries?.nuclei?.version) }}</span>
              </div>
            </el-descriptions-item>
          </el-descriptions>
          <el-skeleton v-else :rows="4" animated />

          <div class="action-buttons" style="margin-top:16px">
            <el-button :icon="Download" :loading="updatingBinaries" @click="handleUpdateBinaries">
              更新工具二进制
            </el-button>
          </div>
        </el-card>
      </el-col>

      <el-col :span="12">
        <el-card shadow="never">
          <template #header>
            <span class="card-title">统计数据</span>
          </template>
          <el-descriptions :column="2" border size="small" v-if="metrics">
            <el-descriptions-item label="活跃项目">{{ metrics.projects }}</el-descriptions-item>
            <el-descriptions-item label="扫描总数">{{ metrics.scans_total }}</el-descriptions-item>
            <el-descriptions-item label="进行中扫描">{{ metrics.scans_running }}</el-descriptions-item>
            <el-descriptions-item label="等待中扫描">{{ metrics.scans_pending }}</el-descriptions-item>
            <el-descriptions-item label="资产总数">{{ metrics.assets_total }}</el-descriptions-item>
            <el-descriptions-item label="漏洞总数">{{ metrics.vulnerabilities_total }}</el-descriptions-item>
            <el-descriptions-item label="开放漏洞">{{ metrics.vulnerabilities_open }}</el-descriptions-item>
            <el-descriptions-item label="已索引模板">{{ metrics.templates_indexed }}</el-descriptions-item>
          </el-descriptions>
          <el-skeleton v-else :rows="4" animated />
        </el-card>
      </el-col>
    </el-row>

    <!-- Templates update -->
    <el-card shadow="never" class="section">
      <template #header><span class="card-title">模板管理</span></template>
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="社区模板数量">{{ metrics?.templates_indexed ?? '-' }}</el-descriptions-item>
        <el-descriptions-item label="模板目录">
          <el-text type="info" size="small">由 nuclei 管理</el-text>
        </el-descriptions-item>
      </el-descriptions>
      <div class="action-buttons" style="margin-top:16px">
        <el-button :icon="Download" :loading="updatingTemplates" @click="handleUpdateTemplates">
          更新社区模板
        </el-button>
        <el-button :icon="Refresh" @click="handleReindex" :loading="reindexing">
          重建模板索引
        </el-button>
      </div>
    </el-card>

    <!-- API Key -->
    <el-card shadow="never" class="section">
      <template #header><span class="card-title">API 配置</span></template>
      <el-form label-width="100px">
        <el-form-item label="API Key">
          <el-input v-model="apiKeyInput" show-password style="max-width:400px" />
          <el-button style="margin-left:8px" type="primary" @click="saveApiKey">保存</el-button>
        </el-form-item>
        <el-form-item label="后端地址">
          <el-input value="http://127.0.0.1:8000" disabled style="max-width:400px" />
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Claude AI -->
    <el-card shadow="never" class="section">
      <template #header><span class="card-title">🤖 Claude AI 配置</span></template>
      <p style="color:#606266;font-size:13px;margin:0 0 16px">
        用于漏洞危害分析与修复建议，Key 存储在服务端数据库中，不写入配置文件。
      </p>
      <el-form label-width="120px">
        <el-form-item label="API Key">
          <el-input
            v-model="claudeKeyInput"
            type="password"
            show-password
            placeholder="sk-ant-..."
            style="max-width:400px"
          />
          <el-button style="margin-left:8px" type="primary" :loading="savingClaude" @click="handleSaveClaude">
            保存
          </el-button>
        </el-form-item>
        <el-form-item label="当前状态">
          <span v-if="claudeConfigured" style="color:#67c23a;font-size:13px">
            ✓ 已配置&nbsp;&nbsp;<el-text type="info" size="small">{{ claudePreview }}</el-text>
          </span>
          <span v-else style="color:#909399;font-size:13px">○ 未配置</span>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Webhook 通知 -->
    <el-card shadow="never" class="section">
      <template #header>
        <span class="card-title">🔔 Webhook 通知</span>
        <el-button type="primary" size="small" style="float:right" @click="openWebhookDialog()">
          + 添加 Webhook
        </el-button>
      </template>

      <el-empty v-if="webhooks.length === 0" description="暂无 Webhook 配置" :image-size="60" />

      <div v-for="wh in webhooks" :key="wh.id" class="webhook-item">
        <div class="webhook-header">
          <span class="webhook-name">{{ wh.name }}</span>
          <el-tag :type="wh.enabled ? 'success' : 'info'" size="small" style="margin-left:8px">
            {{ wh.enabled ? '启用' : '停用' }}
          </el-tag>
          <div style="margin-left:auto;display:flex;gap:8px">
            <el-button size="small" @click="handleTestWebhook(wh)" :loading="testingId === wh.id">测试</el-button>
            <el-button size="small" @click="openWebhookDialog(wh)">编辑</el-button>
            <el-button size="small" type="danger" @click="handleDeleteWebhook(wh)">删除</el-button>
          </div>
        </div>
        <div class="webhook-url">{{ wh.url }}</div>
        <div class="webhook-events">
          <el-tag v-for="ev in wh.events" :key="ev" size="small" type="warning" style="margin-right:4px">
            {{ eventLabel(ev) }}
          </el-tag>
        </div>
      </div>
    </el-card>

    <!-- 修改密码 -->
    <el-card shadow="never" class="section">
      <template #header><span class="card-title">🔑 修改密码</span></template>
      <el-form label-width="80px" style="max-width:420px">
        <el-form-item label="新密码">
          <el-input v-model="newPassword" type="password" show-password placeholder="至少 6 位" />
        </el-form-item>
        <el-form-item label="确认密码">
          <el-input v-model="confirmPassword" type="password" show-password placeholder="再次输入新密码" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="changingPassword" @click="handleChangePassword">
            修改密码
          </el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- Webhook 编辑弹窗 -->
    <el-dialog v-model="webhookDialogVisible" :title="editingWebhook?.id ? '编辑 Webhook' : '添加 Webhook'" width="480px">
      <el-form :model="webhookForm" label-width="100px">
        <el-form-item label="名称">
          <el-input v-model="webhookForm.name" placeholder="如：RocketChat-安全频道" />
        </el-form-item>
        <el-form-item label="Webhook URL">
          <el-input v-model="webhookForm.url" placeholder="https://..." />
        </el-form-item>
        <el-form-item label="触发事件">
          <el-checkbox-group v-model="webhookForm.events">
            <el-checkbox label="scan_completed">扫描完成</el-checkbox>
            <el-checkbox label="scan_failed">扫描失败</el-checkbox>
            <el-checkbox label="vuln_critical">Critical 漏洞</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="webhookForm.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="webhookDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="savingWebhook" @click="handleSaveWebhook">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { Refresh, Download } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  getHealth, getMetrics, updateBinaries, updateTemplatesSystem, reindexTemplates,
  getClaudeSettings, saveClaudeKey,
  getWebhooks, createWebhook, updateWebhook, deleteWebhook, testWebhook,
  changePassword,
} from '@/api'
import { getApiKey, setApiKey, logout } from '@/api'
import { useRouter } from 'vue-router'

const loading = ref(false)
const health = ref(null)
const metrics = ref(null)
const updatingBinaries = ref(false)
const updatingTemplates = ref(false)
const reindexing = ref(false)
const apiKeyInput = ref(getApiKey())

const claudeKeyInput = ref('')
const claudeConfigured = ref(false)
const claudePreview = ref('')
const savingClaude = ref(false)

const router = useRouter()
const newPassword = ref('')
const confirmPassword = ref('')
const changingPassword = ref(false)

async function handleChangePassword() {
  if (newPassword.value.length < 6) {
    ElMessage.warning('密码长度至少 6 位')
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    ElMessage.warning('两次密码输入不一致')
    return
  }
  changingPassword.value = true
  try {
    await changePassword(newPassword.value)
    ElMessage.success('密码已修改，请重新登录')
    newPassword.value = ''
    confirmPassword.value = ''
    logout()
    router.push('/login')
  } finally {
    changingPassword.value = false
  }
}

// Webhook state
const webhooks = ref([])
const webhookDialogVisible = ref(false)
const editingWebhook = ref(null)
const savingWebhook = ref(false)
const testingId = ref(null)
const webhookForm = ref({ name: '', url: '', events: [], enabled: true })

const EVENT_LABELS = {
  scan_completed: '扫描完成',
  scan_failed: '扫描失败',
  vuln_critical: 'Critical漏洞',
}
function eventLabel(ev) { return EVENT_LABELS[ev] || ev }

function cleanVersion(v) {
  if (!v) return ''
  return v
    .replace(/\x1b\[[0-9;]*m/g, '')   // strip ANSI codes
    .split('\n')
    .filter(l => !/^\s*\[(warn|error|ERR)\]/i.test(l) && l.trim())
    .join(' ')
    .trim()
}

async function loadAll() {
  loading.value = true
  try {
    const [h, m] = await Promise.all([getHealth(), getMetrics()])
    health.value = h
    metrics.value = m
  } finally {
    loading.value = false
  }
}

async function handleUpdateBinaries() {
  updatingBinaries.value = true
  try {
    const res = await updateBinaries()
    if (res.success) ElMessage.success('工具二进制更新成功')
    else ElMessage.warning('部分工具更新失败，请查看日志')
    loadAll()
  } finally {
    updatingBinaries.value = false
  }
}

async function handleUpdateTemplates() {
  updatingTemplates.value = true
  try {
    await updateTemplatesSystem()
    ElMessage.success('模板更新已触发（后台进行中）')
  } finally {
    updatingTemplates.value = false
  }
}

async function handleReindex() {
  reindexing.value = true
  try {
    await reindexTemplates()
    ElMessage.success('模板重建索引已触发')
  } finally {
    reindexing.value = false
  }
}

function saveApiKey() {
  setApiKey(apiKeyInput.value)
  ElMessage.success('API Key 已保存，下次请求生效')
}

async function loadClaudeSettings() {
  try {
    const res = await getClaudeSettings()
    claudeConfigured.value = res.configured
    claudePreview.value = res.key_preview || ''
  } catch {
    // ignore
  }
}

async function handleSaveClaude() {
  if (!claudeKeyInput.value.trim()) {
    ElMessage.warning('请输入 API Key')
    return
  }
  savingClaude.value = true
  try {
    await saveClaudeKey(claudeKeyInput.value.trim())
    ElMessage.success('Claude API Key 已保存')
    claudeKeyInput.value = ''
    await loadClaudeSettings()
  } finally {
    savingClaude.value = false
  }
}

async function loadWebhooks() {
  try {
    webhooks.value = await getWebhooks()
  } catch {
    webhooks.value = []
  }
}

function openWebhookDialog(wh = null) {
  editingWebhook.value = wh
  if (wh) {
    webhookForm.value = { name: wh.name, url: wh.url, events: [...wh.events], enabled: wh.enabled }
  } else {
    webhookForm.value = { name: '', url: '', events: [], enabled: true }
  }
  webhookDialogVisible.value = true
}

async function handleSaveWebhook() {
  if (!webhookForm.value.url.trim()) {
    ElMessage.warning('请填写 Webhook URL')
    return
  }
  savingWebhook.value = true
  try {
    if (editingWebhook.value?.id) {
      await updateWebhook(editingWebhook.value.id, webhookForm.value)
      ElMessage.success('Webhook 已更新')
    } else {
      await createWebhook(webhookForm.value)
      ElMessage.success('Webhook 已创建')
    }
    webhookDialogVisible.value = false
    await loadWebhooks()
  } finally {
    savingWebhook.value = false
  }
}

async function handleDeleteWebhook(wh) {
  try {
    await ElMessageBox.confirm(`确认删除 Webhook「${wh.name}」?`, '确认', { type: 'warning' })
  } catch { return }
  await deleteWebhook(wh.id)
  ElMessage.success('已删除')
  await loadWebhooks()
}

async function handleTestWebhook(wh) {
  testingId.value = wh.id
  try {
    await testWebhook(wh.id)
    ElMessage.success('测试消息已发送')
  } finally {
    testingId.value = null
  }
}

onMounted(() => {
  loadAll()
  loadClaudeSettings()
  loadWebhooks()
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

.section { margin-bottom: 16px; }

.card-title { font-weight: 600; }

.binary-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.binary-version {
  font-size: 12px;
  color: #606266;
  font-family: monospace;
}

.action-buttons {
  display: flex;
  gap: 8px;
}

.webhook-item {
  border: 1px solid #ebeef5;
  border-radius: 6px;
  padding: 12px 16px;
  margin-bottom: 10px;
}
.webhook-header {
  display: flex;
  align-items: center;
  margin-bottom: 6px;
}
.webhook-name {
  font-weight: 600;
  font-size: 14px;
}
.webhook-url {
  font-size: 12px;
  color: #606266;
  font-family: monospace;
  word-break: break-all;
  margin-bottom: 6px;
}
.webhook-events {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
</style>
