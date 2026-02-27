<template>
  <div class="page">
    <div class="page-header">
      <div class="header-left">
        <el-button :icon="ArrowLeft" link @click="$router.back()">返回</el-button>
        <h2>扫描详情 #{{ id }}</h2>
      </div>
      <div class="header-actions" v-if="scan">
        <el-button v-if="isActive" type="warning" @click="handleCancel">取消扫描</el-button>
        <el-button v-if="isTerminal" type="primary" @click="handleRerun">重新运行</el-button>
      </div>
    </div>

    <div v-if="scan" class="scan-content">
      <!-- Info cards -->
      <el-row :gutter="16" class="info-row">
        <el-col :span="16">
          <el-card shadow="never">
            <el-descriptions :column="2" border size="small">
              <el-descriptions-item label="扫描 ID">{{ scan.id }}</el-descriptions-item>
              <el-descriptions-item label="扫描类型">{{ SCAN_TYPE_LABELS[scan.scan_type] }}</el-descriptions-item>
              <el-descriptions-item label="状态">
                <el-tag :type="statusType(scan.status)" :class="{ pulse: isActive }">
                  {{ statusLabel(scan.status) }}
                </el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="项目 ID">{{ scan.project_id }}</el-descriptions-item>
              <el-descriptions-item label="发现资产">{{ scan.assets_discovered }}</el-descriptions-item>
              <el-descriptions-item label="发现漏洞">{{ scan.vulns_found }}</el-descriptions-item>
              <el-descriptions-item label="开始时间">{{ formatDate(scan.started_at) }}</el-descriptions-item>
              <el-descriptions-item label="完成时间">{{ formatDate(scan.completed_at) }}</el-descriptions-item>
              <el-descriptions-item label="发现耗时">{{ formatDuration(scan.discovery_duration_seconds) }}</el-descriptions-item>
              <el-descriptions-item label="总耗时">{{ formatDuration(scan.duration_seconds) }}</el-descriptions-item>
              <el-descriptions-item label="扫描目标" :span="2">
                <el-tag v-for="t in (scan.targets_input || [])" :key="t" size="small" class="target-tag">{{ t }}</el-tag>
              </el-descriptions-item>
              <el-descriptions-item v-if="scan.error_message" label="错误信息" :span="2">
                <el-text type="danger">{{ scan.error_message }}</el-text>
              </el-descriptions-item>
            </el-descriptions>
          </el-card>
        </el-col>
        <el-col :span="8">
          <el-card shadow="never" class="phase-card">
            <template #header><span class="card-title">扫描阶段</span></template>
            <el-timeline>
              <el-timeline-item
                v-for="phase in phases"
                :key="phase.label"
                :type="phase.type"
                :timestamp="phase.time"
                :hollow="!phase.done"
              >
                {{ phase.label }}
              </el-timeline-item>
            </el-timeline>
          </el-card>
        </el-col>
      </el-row>

      <!-- Quick links -->
      <el-row :gutter="16" class="quick-links" v-if="scan.assets_discovered > 0 || scan.vulns_found > 0 || scan.scan_type === 'web_crawl'">
        <el-col :span="24">
          <el-card shadow="never">
            <div class="quick-link-row">
              <el-button
                v-if="scan.assets_discovered > 0"
                :icon="Monitor"
                type="primary"
                plain
                @click="$router.push({ path: '/assets', query: { scan_id: scan.id } })"
              >
                查看 {{ scan.assets_discovered }} 个发现的资产
              </el-button>
              <el-button
                v-if="scan.vulns_found > 0"
                :icon="Warning"
                type="danger"
                plain
                @click="$router.push({ path: '/vulnerabilities', query: { scan_id: scan.id } })"
              >
                查看 {{ scan.vulns_found }} 个漏洞
              </el-button>
              <el-button
                v-if="scan.scan_type === 'web_crawl'"
                :icon="Link"
                type="warning"
                plain
                @click="$router.push({ path: '/web-findings', query: { scan_id: scan.id } })"
              >
                查看 Web 爬取结果
              </el-button>
            </div>
          </el-card>
        </el-col>
      </el-row>

      <!-- Log viewer -->
      <el-card shadow="never" class="log-card">
        <template #header>
          <div class="log-header">
            <span class="card-title">运行日志</span>
            <div class="log-actions">
              <el-tag v-if="isActive" type="primary" size="small" effect="plain">自动刷新中</el-tag>
              <el-button link :icon="Refresh" @click="loadLogs">刷新</el-button>
              <el-checkbox v-model="autoScroll" label="自动滚动" size="small" />
            </div>
          </div>
        </template>
        <div class="log-viewer" ref="logContainer">
          <pre class="log-content" v-if="logs">{{ logs }}</pre>
          <el-empty v-else description="暂无日志" :image-size="60" />
        </div>
      </el-card>
    </div>

    <el-skeleton v-else :rows="8" animated />
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, nextTick, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ArrowLeft, Refresh, Monitor, Warning, Link } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getScan, getScanLogs, cancelScan, rerunScan } from '@/api'
import { statusType, statusLabel, SCAN_TYPE_LABELS, ACTIVE_STATUSES, TERMINAL_STATUSES, formatDate, formatDuration } from '@/utils'

const route = useRoute()
const router = useRouter()
// Capture once — do NOT use reactive route.params.id. Vue Router updates the
// global route object BEFORE onUnmounted fires, so a polling tick could see
// id = undefined and loop forever on GET /scans/undefined.
const id = route.params.id

const scan = ref(null)
const logs = ref('')
const autoScroll = ref(true)
const logContainer = ref()

const isActive = computed(() => ACTIVE_STATUSES.has(scan.value?.status))
const isTerminal = computed(() => TERMINAL_STATUSES.has(scan.value?.status))

const phases = computed(() => {
  if (!scan.value) return []
  const s = scan.value
  const created = { label: '已创建', type: 'primary', time: formatDate(s.created_at), done: true }
  const running = { label: '开始运行', type: 'primary', time: formatDate(s.started_at), done: !!s.started_at }
  const discovery = {
    label: '资产发现完成', type: 'success',
    time: formatDate(s.discovery_completed_at),
    done: !!s.discovery_completed_at,
  }
  const vulnStart = {
    label: '漏洞扫描开始', type: 'warning',
    time: formatDate(s.vuln_scan_started_at),
    done: !!s.vuln_scan_started_at,
  }
  const done = {
    label: statusLabel(s.status),
    type: s.status === 'completed' ? 'success' : s.status === 'failed' ? 'danger' : 'info',
    time: formatDate(s.completed_at),
    done: isTerminal.value,
  }

  const list = [created, running]
  if (['discovery', 'full'].includes(s.scan_type)) list.push(discovery)
  if (['vuln_scan', 'full'].includes(s.scan_type)) list.push(vulnStart)
  list.push(done)
  return list
})

async function loadScan() {
  const data = await getScan(id)
  scan.value = data
}

async function loadLogs() {
  try {
    const text = await getScanLogs(id, 500)
    logs.value = typeof text === 'string' ? text : (text?.data || '')
    if (autoScroll.value) {
      await nextTick()
      if (logContainer.value) {
        logContainer.value.scrollTop = logContainer.value.scrollHeight
      }
    }
  } catch {
    // no logs yet
  }
}

async function handleCancel() {
  await cancelScan(id)
  ElMessage.success('取消请求已发送')
  loadScan()
}

async function handleRerun() {
  const res = await rerunScan(id)
  ElMessage.success(`已重新提交为扫描 #${res.id}`)
  router.push(`/scans/${res.id}`)
}

let pollTimer = null

function startPolling() {
  pollTimer = setInterval(async () => {
    await loadScan()
    await loadLogs()
    if (isTerminal.value) stopPolling()
  }, 3000)
}

function stopPolling() {
  clearInterval(pollTimer)
  pollTimer = null
}

onMounted(async () => {
  await loadScan()
  await loadLogs()
  if (isActive.value) startPolling()
})

watch(isActive, (val) => {
  if (val && !pollTimer) startPolling()
  else if (!val) stopPolling()
})

onUnmounted(() => stopPolling())
</script>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 8px;
}

.header-left h2 { margin: 0; font-size: 22px; font-weight: 600; }

.info-row { margin-bottom: 12px; }

.quick-links { margin-bottom: 12px; }

.quick-link-row {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}

.card-title { font-weight: 600; }

.target-tag { margin: 2px; }

.phase-card { }

.log-card { }

.log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.log-actions {
  display: flex;
  align-items: center;
  gap: 12px;
}

.log-viewer {
  background: #1a1a2e;
  border-radius: 6px;
  padding: 12px;
  height: 380px;
  overflow-y: auto;
}

.log-content {
  margin: 0;
  font-family: 'JetBrains Mono', 'Fira Code', Consolas, monospace;
  font-size: 12px;
  color: #b0bec5;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
}

.pulse {
  animation: pulse 2s infinite;
}
@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.6; }
}
</style>
