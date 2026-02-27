<template>
  <div class="login-bg">
    <div class="login-card">
      <div class="login-logo">
        <span class="logo-icon">🛡️</span>
        <span class="logo-text">HUNT3R</span>
      </div>
      <p class="login-subtitle">企业资产风险暴露面管理系统</p>

      <el-form @submit.prevent="handleLogin" class="login-form">
        <el-form-item>
          <el-input
            v-model="password"
            type="password"
            show-password
            placeholder="请输入密码"
            size="large"
            @keyup.enter="handleLogin"
            :disabled="loading"
          />
        </el-form-item>
        <el-form-item v-if="errorMsg">
          <el-text type="danger" size="small">{{ errorMsg }}</el-text>
        </el-form-item>
        <el-form-item>
          <el-button
            type="primary"
            size="large"
            :loading="loading"
            class="login-btn"
            @click="handleLogin"
          >
            登 录
          </el-button>
        </el-form-item>
      </el-form>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { loginWithKey } from '@/api'

const router = useRouter()
const password = ref('')
const loading = ref(false)
const errorMsg = ref('')

async function handleLogin() {
  if (!password.value.trim()) {
    errorMsg.value = '请输入密码'
    return
  }
  loading.value = true
  errorMsg.value = ''
  try {
    const ok = await loginWithKey(password.value)
    if (ok) {
      router.push('/')
    } else {
      errorMsg.value = '密码错误，请重试'
    }
  } catch {
    errorMsg.value = '密码错误，请重试'
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-bg {
  min-height: 100vh;
  background: #1a1f2e;
  display: flex;
  align-items: center;
  justify-content: center;
}

.login-card {
  background: #fff;
  border-radius: 12px;
  padding: 48px 40px;
  width: 380px;
  box-shadow: 0 20px 60px rgba(0, 0, 0, 0.4);
  text-align: center;
}

.login-logo {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  margin-bottom: 8px;
}

.logo-icon {
  font-size: 32px;
}

.logo-text {
  font-size: 28px;
  font-weight: 700;
  letter-spacing: 3px;
  color: #1a1f2e;
}

.login-subtitle {
  color: #909399;
  font-size: 13px;
  margin: 0 0 32px;
}

.login-form {
  text-align: left;
}

.login-btn {
  width: 100%;
}
</style>
