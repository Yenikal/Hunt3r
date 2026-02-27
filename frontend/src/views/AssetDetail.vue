<template>
  <div class="page">
    <div class="page-header">
      <el-button :icon="ArrowLeft" link @click="$router.back()">返回</el-button>
      <h2>资产详情：{{ asset?.ip }}</h2>
    </div>

    <div v-if="asset">
      <el-row :gutter="16">
        <!-- Asset info -->
        <el-col :span="10">
          <el-card shadow="never">
            <template #header><span class="card-title">基本信息</span></template>
            <el-descriptions :column="1" border size="small">
              <el-descriptions-item label="IP 地址">{{ asset.ip }}</el-descriptions-item>
              <el-descriptions-item label="主机名">{{ asset.hostname || '-' }}</el-descriptions-item>
              <el-descriptions-item label="操作系统">{{ asset.os_guess || '-' }}</el-descriptions-item>
              <el-descriptions-item label="资产类型">{{ asset.asset_type || '-' }}</el-descriptions-item>
              <el-descriptions-item label="存活状态">
                <el-tag :type="asset.is_alive ? 'success' : 'danger'" size="small">
                  {{ asset.is_alive ? '存活' : '不活跃' }}
                </el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="首次发现">{{ formatDate(asset.first_seen_at) }}</el-descriptions-item>
              <el-descriptions-item label="最后发现">{{ formatDate(asset.last_seen_at) }}</el-descriptions-item>
              <el-descriptions-item label="漏洞数量">
                <el-text :type="asset.vuln_count > 0 ? 'danger' : 'success'">
                  {{ asset.vuln_count }}
                </el-text>
              </el-descriptions-item>
            </el-descriptions>

            <!-- Severity breakdown -->
            <div v-if="asset.vuln_count > 0" class="vuln-severity-breakdown">
              <div v-for="(count, sev) in asset.vuln_severities" :key="sev" class="sev-item">
                <el-tag :type="severityType(sev)" size="small">{{ severityLabel(sev) }}</el-tag>
                <span class="sev-count">{{ count }}</span>
              </div>
            </div>
          </el-card>
        </el-col>

        <!-- Ports & services -->
        <el-col :span="14">
          <el-card shadow="never">
            <template #header>
              <span class="card-title">端口 & 服务（{{ asset.ports?.length || 0 }}）</span>
            </template>
            <el-table :data="asset.ports" size="small" max-height="340">
              <el-table-column label="端口" prop="port_number" width="80" />
              <el-table-column label="协议" prop="protocol" width="70" />
              <el-table-column label="状态" width="70">
                <template #default="{ row }">
                  <el-tag type="success" size="small">{{ row.state }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="服务" prop="service_name" min-width="100" show-overflow-tooltip />
              <el-table-column label="标题/Banner" min-width="180" show-overflow-tooltip>
                <template #default="{ row }">
                  {{ row.service?.http_title || row.banner || '-' }}
                </template>
              </el-table-column>
              <el-table-column label="HTTP状态" width="85" align="center">
                <template #default="{ row }">
                  <el-tag v-if="row.service?.http_status_code" size="small" :type="httpStatusType(row.service.http_status_code)">
                    {{ row.service.http_status_code }}
                  </el-tag>
                  <span v-else>-</span>
                </template>
              </el-table-column>
            </el-table>
          </el-card>
        </el-col>
      </el-row>

      <!-- Vulnerabilities -->
      <el-card shadow="never" style="margin-top:16px">
        <template #header>
          <span class="card-title">关联漏洞（{{ totalVulns }}）</span>
        </template>
        <el-table :data="vulns" size="small" v-loading="vulnLoading">
          <el-table-column label="严重级别" width="90">
            <template #default="{ row }">
              <el-tag :type="severityType(row.severity)" size="small">{{ severityLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="模板" prop="template_name" min-width="200" show-overflow-tooltip />
          <el-table-column label="CVE" prop="cve_id" width="140">
            <template #default="{ row }">{{ row.cve_id || '-' }}</template>
          </el-table-column>
          <el-table-column label="匹配位置" prop="matched_at" min-width="200" show-overflow-tooltip />
          <el-table-column label="状态" width="100">
            <template #default="{ row }">
              <el-select v-model="row.status" size="small" @change="updateStatus(row)">
                <el-option v-for="s in vulnStatusOptions" :key="s.value" :value="s.value" :label="s.label" />
              </el-select>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>

    <el-skeleton v-else :rows="10" animated />
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { ArrowLeft } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getAsset, getAssetVulnerabilities, updateVulnStatus } from '@/api'
import { severityType, severityLabel, VULN_STATUS_OPTIONS, formatDate } from '@/utils'

const route = useRoute()
const id = route.params.id

const asset = ref(null)
const vulns = ref([])
const totalVulns = ref(0)
const vulnLoading = ref(false)

const vulnStatusOptions = VULN_STATUS_OPTIONS

function httpStatusType(code) {
  if (code >= 200 && code < 300) return 'success'
  if (code >= 300 && code < 400) return 'warning'
  if (code >= 400) return 'danger'
  return 'info'
}

async function updateStatus(row) {
  try {
    await updateVulnStatus(row.id, row.status)
    ElMessage.success('状态已更新')
  } catch {
    // handled
  }
}

onMounted(async () => {
  const [a, v] = await Promise.all([
    getAsset(id),
    getAssetVulnerabilities(id, { limit: 100 }),
  ])
  asset.value = a
  vulns.value = Array.isArray(v) ? v : []
  totalVulns.value = vulns.value.length
})
</script>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}
.page-header h2 { margin: 0; font-size: 22px; font-weight: 600; }

.card-title { font-weight: 600; }

.vuln-severity-breakdown {
  margin-top: 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.sev-item {
  display: flex;
  align-items: center;
  gap: 4px;
}

.sev-count {
  font-weight: 700;
  color: #303133;
}
</style>
