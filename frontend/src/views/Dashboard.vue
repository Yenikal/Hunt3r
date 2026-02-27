<template>
  <div class="page">
    <div class="page-header">
      <h2>仪表板</h2>
      <el-button type="primary" :icon="Plus" @click="$router.push('/scans')">新建扫描</el-button>
    </div>

    <!-- Stat cards -->
    <el-row :gutter="16" class="stat-row">
      <el-col :span="6" v-for="card in statCards" :key="card.title">
        <el-card class="stat-card" shadow="never">
          <div class="stat-inner">
            <div class="stat-left">
              <div class="stat-value">{{ card.value }}</div>
              <div class="stat-title">{{ card.title }}</div>
            </div>
            <div class="stat-icon" :style="{ background: card.bg }">
              <el-icon :size="24" :color="card.color"><component :is="card.icon" /></el-icon>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-row :gutter="16" class="content-row">
      <!-- Vulnerability severity chart -->
      <el-col :span="10">
        <el-card shadow="never">
          <template #header><span class="card-title">漏洞严重级别分布</span></template>
          <div v-if="hasVulnData" class="chart-container">
            <div v-for="item in severityChartData" :key="item.name" class="severity-bar-row">
              <span class="severity-label" :style="{ color: item.color }">{{ item.label }}</span>
              <div class="severity-bar-wrap">
                <div class="severity-bar" :style="{ width: item.pct + '%', background: item.color }" />
              </div>
              <span class="severity-count">{{ item.value }}</span>
            </div>
          </div>
          <el-empty v-else description="暂无漏洞数据" :image-size="80" />
        </el-card>
      </el-col>

      <!-- Recent scans -->
      <el-col :span="14">
        <el-card shadow="never">
          <template #header>
            <div class="card-header-row">
              <span class="card-title">最近扫描</span>
              <el-button link type="primary" @click="$router.push('/scans')">查看全部</el-button>
            </div>
          </template>
          <el-table :data="recentScans" size="small" v-loading="loading">
            <el-table-column label="ID" prop="id" width="60" />
            <el-table-column label="类型" width="90">
              <template #default="{ row }">{{ SCAN_TYPE_LABELS[row.scan_type] }}</template>
            </el-table-column>
            <el-table-column label="状态" width="100">
              <template #default="{ row }">
                <el-tag :type="statusType(row.status)" size="small" disable-transitions>
                  {{ statusLabel(row.status) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="资产" prop="assets_discovered" width="60" align="center" />
            <el-table-column label="漏洞" prop="vulns_found" width="60" align="center" />
            <el-table-column label="开始时间">
              <template #default="{ row }">{{ formatDate(row.started_at) }}</template>
            </el-table-column>
            <el-table-column label="" width="70">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="$router.push(`/scans/${row.id}`)">
                  详情
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { Plus, Monitor, Warning, Search, FolderOpened } from '@element-plus/icons-vue'
import { getMetrics, getScans } from '@/api'
import { statusType, statusLabel, SCAN_TYPE_LABELS, formatDate, SEVERITY_CONFIG } from '@/utils'

const loading = ref(false)
const metrics = ref({})
const recentScans = ref([])

const statCards = computed(() => [
  {
    title: '资产总数', value: metrics.value.assets_total ?? '-',
    icon: 'Monitor', color: '#409eff', bg: 'rgba(64,158,255,0.1)',
  },
  {
    title: '开放漏洞', value: metrics.value.vulnerabilities_open ?? '-',
    icon: 'Warning', color: '#f56c6c', bg: 'rgba(245,108,108,0.1)',
  },
  {
    title: '进行中扫描', value: (metrics.value.scans_running ?? 0) + (metrics.value.scans_pending ?? 0),
    icon: 'Search', color: '#e6a23c', bg: 'rgba(230,162,60,0.1)',
  },
  {
    title: '活跃项目', value: metrics.value.projects ?? '-',
    icon: 'FolderOpened', color: '#67c23a', bg: 'rgba(103,194,58,0.1)',
  },
])

const hasVulnData = computed(() => {
  const bySev = metrics.value.vulnerabilities_by_severity || {}
  return Object.values(bySev).some(v => v > 0)
})

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const severityChartData = computed(() => {
  const bySev = metrics.value.vulnerabilities_by_severity || {}
  const total = Object.values(bySev).reduce((a, b) => a + b, 0) || 1
  return SEVERITY_ORDER.filter(s => bySev[s]).map(s => ({
    name: s,
    label: SEVERITY_CONFIG[s]?.label || s,
    color: SEVERITY_CONFIG[s]?.color || '#909399',
    value: bySev[s] || 0,
    pct: Math.round(((bySev[s] || 0) / total) * 100),
  }))
})

async function loadData() {
  loading.value = true
  try {
    const [m, s] = await Promise.all([
      getMetrics(),
      getScans({ limit: 10 }),
    ])
    metrics.value = m
    recentScans.value = Array.isArray(s) ? s : (s.items || [])
  } catch {
    // errors handled by interceptor
  } finally {
    loading.value = false
  }
}

onMounted(loadData)
</script>

<style scoped>
.page { }

.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}

.page-header h2 {
  margin: 0;
  font-size: 22px;
  font-weight: 600;
  color: #303133;
}

.stat-row { margin-bottom: 16px; }

.stat-card { border-radius: 8px; }

.stat-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.stat-value {
  font-size: 32px;
  font-weight: 700;
  color: #303133;
  line-height: 1;
}

.stat-title {
  font-size: 13px;
  color: #909399;
  margin-top: 6px;
}

.stat-icon {
  width: 54px;
  height: 54px;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.content-row { }

.card-title {
  font-weight: 600;
  color: #303133;
}

.card-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.chart-container {
  padding: 8px 0;
}

.severity-bar-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
}

.severity-label {
  width: 36px;
  font-size: 12px;
  font-weight: 600;
  text-align: right;
  flex-shrink: 0;
}

.severity-bar-wrap {
  flex: 1;
  background: #f5f7fa;
  border-radius: 4px;
  height: 18px;
  overflow: hidden;
}

.severity-bar {
  height: 100%;
  border-radius: 4px;
  min-width: 4px;
  transition: width 0.6s ease;
}

.severity-count {
  width: 36px;
  font-size: 13px;
  color: #606266;
  text-align: right;
  flex-shrink: 0;
}
</style>
