import axios from 'axios'
import { ElMessage } from 'element-plus'

export function getApiKey() {
  return localStorage.getItem('hunt3r_api_key') || ''
}

export function setApiKey(key) {
  localStorage.setItem('hunt3r_api_key', key)
}

export async function loginWithKey(key) {
  const res = await axios.get('/api/v1/system/metrics', {
    headers: { 'X-API-Key': key },
    validateStatus: s => s === 200,
  })
  if (res.status === 200) {
    localStorage.setItem('hunt3r_api_key', key)
    return true
  }
  return false
}

export function logout() {
  localStorage.removeItem('hunt3r_api_key')
}

const http = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

http.interceptors.request.use(config => {
  config.headers['X-API-Key'] = getApiKey()
  return config
})

http.interceptors.response.use(
  res => res.data,
  err => {
    if (!err.config?.skipErrorHandler) {
      const msg = err.response?.data?.detail || err.message || '请求失败'
      ElMessage.error(typeof msg === 'string' ? msg : JSON.stringify(msg))
    }
    return Promise.reject(err)
  }
)

// ===== System =====
export const getHealth = () => axios.get('/api/v1/system/health').then(r => r.data)
export const getMetrics = () => http.get('/system/metrics')
export const updateBinaries = () => http.post('/system/binaries/update')
export const updateTemplatesSystem = () => http.post('/system/templates/update')
export const getClaudeSettings = () => http.get('/system/settings/claude', { skipErrorHandler: true })
export const saveClaudeKey = (key) => http.put('/system/settings/claude', { api_key: key })
export const changePassword = (newPwd) => http.put('/system/settings/password', { new_password: newPwd })
export const getWebhooks = () => http.get('/system/webhooks', { skipErrorHandler: true })
export const createWebhook = (data) => http.post('/system/webhooks', data)
export const updateWebhook = (id, data) => http.put(`/system/webhooks/${id}`, data)
export const deleteWebhook = (id) => http.delete(`/system/webhooks/${id}`)
export const testWebhook = (id) => http.post(`/system/webhooks/${id}/test`)

// ===== Projects =====
export const getProjects = (params) => http.get('/projects/', { params })
export const getProject = (id) => http.get(`/projects/${id}`)
export const createProject = (data) => http.post('/projects/', data)
export const updateProject = (id, data) => http.put(`/projects/${id}`, data)
export const deleteProject = (id) => http.delete(`/projects/${id}`)

// ===== Scans =====
export const getScans = (params) => http.get('/scans/', { params })
export const getScan = (id) => http.get(`/scans/${id}`)
export const getScanStatus = (id) => http.get(`/scans/${id}/status`)
export const getScanLogs = (id, tail = 300) => http.get(`/scans/${id}/logs`, {
  params: { tail },
  transformResponse: [data => data],   // keep as raw text
})
export const createScan = (data) => http.post('/scans/', data)
export const cancelScan = (id) => http.post(`/scans/${id}/cancel`)
export const rerunScan = (id) => http.post(`/scans/${id}/rerun`)
export const deleteScan = (id) => http.delete(`/scans/${id}`)

// ===== Assets =====
export const getAssets = (params) => http.get('/assets/', { params })
export const getAsset = (id) => http.get(`/assets/${id}`)
export const getAssetVulnerabilities = (id, params) => http.get(`/assets/${id}/vulnerabilities`, { params })
export const exportAssets = (params) => http.get('/assets/export', {
  params,
  responseType: params.format === 'csv' ? 'blob' : 'json',
})

// ===== Vulnerabilities =====
export const getVulnerabilities = (params) => http.get('/vulnerabilities/', { params })
export const getVulnSummary = (params) => http.get('/vulnerabilities/summary', { params })
export const getVulnerability = (id) => http.get(`/vulnerabilities/${id}`)
export const updateVulnStatus = (id, status) => http.put(`/vulnerabilities/${id}/status`, { status })
export const getVulnsByCve = (cveId, params) => http.get(`/vulnerabilities/cve/${cveId}`, { params })
export const exportVulnerabilities = (params) => http.get('/vulnerabilities/export', {
  params,
  responseType: ['csv'].includes(params.format) ? 'blob' : 'json',
})
export const analyzeVulnerability = (id) => http.post(`/vulnerabilities/${id}/ai-analysis`, null, { skipErrorHandler: true })

// ===== Web Findings =====
export const getWebFindings = (params) => http.get('/web-findings/', { params })
export const getWebFindingsSummary = (params) => http.get('/web-findings/summary', { params })
export const getWebFinding = (id) => http.get(`/web-findings/${id}`)
export const updateWebFindingStatus = (id, status) => http.put(`/web-findings/${id}/status`, { status })

// ===== Templates =====
export const getTemplates = (params) => http.get('/templates/', { params })
export const getTemplate = (id) => http.get(`/templates/${id}`)
export const uploadTemplate = (file) => {
  const form = new FormData()
  form.append('file', file)
  return http.post('/templates/upload', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}
export const reindexTemplates = () => http.post('/templates/reindex')

// ===== Helpers =====
export function downloadBlob(data, filename) {
  const url = URL.createObjectURL(new Blob([data]))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}
