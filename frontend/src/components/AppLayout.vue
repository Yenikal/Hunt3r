<template>
  <el-container class="layout-root">
    <!-- Sidebar -->
    <el-aside width="220px" class="sidebar">
      <div class="logo">
        <span class="logo-icon">🛡️</span>
        <span class="logo-text">HUNT3R</span>
      </div>
      <el-menu
        :default-active="activeMenu"
        router
        class="sidebar-menu"
        :collapse="false"
      >
        <el-menu-item index="/">
          <el-icon><Odometer /></el-icon>
          <span>仪表板</span>
        </el-menu-item>
        <el-menu-item index="/projects">
          <el-icon><FolderOpened /></el-icon>
          <span>项目管理</span>
        </el-menu-item>
        <el-menu-item index="/scans">
          <el-icon><Search /></el-icon>
          <span>扫描任务</span>
        </el-menu-item>
        <el-menu-item index="/assets">
          <el-icon><Monitor /></el-icon>
          <span>资产管理</span>
        </el-menu-item>
        <el-menu-item index="/vulnerabilities">
          <el-icon><Warning /></el-icon>
          <span>漏洞管理</span>
        </el-menu-item>
        <el-menu-item index="/web-findings">
          <el-icon><Link /></el-icon>
          <span>Web爬取</span>
        </el-menu-item>
        <el-menu-item index="/templates">
          <el-icon><Document /></el-icon>
          <span>模板管理</span>
        </el-menu-item>
        <el-menu-item index="/system">
          <el-icon><Setting /></el-icon>
          <span>系统状态</span>
        </el-menu-item>
      </el-menu>
    </el-aside>

    <!-- Main area -->
    <el-container class="main-container">
      <!-- Header -->
      <el-header class="header">
        <div class="header-left">
          <el-breadcrumb separator="/">
            <el-breadcrumb-item :to="{ path: '/' }">首页</el-breadcrumb-item>
            <el-breadcrumb-item v-if="currentRoute.name !== 'Dashboard'">
              {{ routeLabel }}
            </el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <el-tooltip content="API Key 设置" placement="bottom">
            <el-button :icon="Key" circle size="small" @click="showSettings = true" />
          </el-tooltip>
          <el-tooltip content="退出登录" placement="bottom">
            <el-button :icon="SwitchButton" circle size="small" @click="handleLogout" />
          </el-tooltip>
          <el-tag :type="healthType" size="small" class="health-tag">
            <span class="health-inner">
              <el-icon v-if="healthType === 'success'"><CircleCheck /></el-icon>
              <el-icon v-else><CircleClose /></el-icon>
              <span>{{ healthLabel }}</span>
            </span>
          </el-tag>
        </div>
      </el-header>

      <!-- Content -->
      <el-main class="main-content">
        <router-view />
      </el-main>
    </el-container>
  </el-container>

  <!-- API Key Settings Dialog -->
  <el-dialog v-model="showSettings" title="API Key 设置" width="480px">
    <el-form>
      <el-form-item label="API Key">
        <el-input v-model="tmpApiKey" show-password placeholder="输入 API Key" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="showSettings = false">取消</el-button>
      <el-button type="primary" @click="saveApiKey">保存</el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Key, Link, SwitchButton } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { getHealth } from '@/api'
import { getApiKey, setApiKey, logout } from '@/api'

const route = useRoute()
const router = useRouter()
const showSettings = ref(false)
const tmpApiKey = ref(getApiKey())
const healthOk = ref(null)

const activeMenu = computed(() => {
  const path = route.path
  if (path.startsWith('/scans')) return '/scans'
  if (path.startsWith('/assets')) return '/assets'
  if (path.startsWith('/vulnerabilities')) return '/vulnerabilities'
  if (path.startsWith('/web-findings')) return '/web-findings'
  return path
})

const currentRoute = computed(() => route)

const ROUTE_LABELS = {
  Dashboard: '仪表板',
  Projects: '项目管理',
  Scans: '扫描任务',
  ScanDetail: '扫描详情',
  Assets: '资产管理',
  AssetDetail: '资产详情',
  Vulnerabilities: '漏洞管理',
  WebFindings: 'Web爬取结果',
  Templates: '模板管理',
  System: '系统状态',
}

const routeLabel = computed(() => ROUTE_LABELS[route.name] || route.name)

const healthType = computed(() => {
  if (healthOk.value === null) return 'info'
  return healthOk.value ? 'success' : 'danger'
})
const healthLabel = computed(() => {
  if (healthOk.value === null) return '检测中...'
  return healthOk.value ? '系统正常' : '系统异常'
})

function saveApiKey() {
  setApiKey(tmpApiKey.value)
  showSettings.value = false
  ElMessage.success('API Key 已保存')
  checkHealth()
}

function handleLogout() {
  logout()
  router.push('/login')
}

let healthTimer = null

async function checkHealth() {
  try {
    const data = await getHealth()
    healthOk.value = data.status === 'healthy'
  } catch {
    healthOk.value = false
  }
}

onMounted(() => {
  checkHealth()
  healthTimer = setInterval(checkHealth, 30000)
})

onUnmounted(() => {
  clearInterval(healthTimer)
})
</script>

<style scoped>
.layout-root {
  height: 100vh;
  overflow: hidden;
}

.sidebar {
  background: #1a1f2e;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.logo {
  height: 60px;
  display: flex;
  align-items: center;
  padding: 0 20px;
  gap: 10px;
  border-bottom: 1px solid rgba(255,255,255,0.1);
}

.logo-icon {
  font-size: 24px;
}

.logo-text {
  color: #fff;
  font-size: 18px;
  font-weight: 700;
  letter-spacing: 2px;
}

.sidebar-menu {
  flex: 1;
  border: none;
  background: transparent;
  --el-menu-text-color: rgba(255,255,255,0.7);
  --el-menu-hover-text-color: #fff;
  --el-menu-active-color: #409eff;
  --el-menu-hover-bg-color: rgba(255,255,255,0.08);
  --el-menu-active-bg-color: rgba(64,158,255,0.15);
  --el-menu-bg-color: transparent;
  overflow-y: auto;
}

:deep(.el-menu-item) {
  height: 48px;
  margin: 2px 8px;
  border-radius: 8px;
}

:deep(.el-menu-item.is-active) {
  background: rgba(64,158,255,0.2) !important;
  color: #409eff !important;
}

.main-container {
  overflow: hidden;
}

.header {
  height: 60px;
  background: #fff;
  border-bottom: 1px solid #e4e7ed;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  box-shadow: 0 1px 4px rgba(0,0,0,0.06);
}

.header-right {
  display: flex;
  align-items: center;
  gap: 12px;
}

.health-tag {
  cursor: default;
}

.health-inner {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.main-content {
  background: #f5f7fa;
  overflow-y: auto;
  padding: 20px 24px;
}
</style>
