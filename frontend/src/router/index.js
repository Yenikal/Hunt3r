import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  {
    path: '/',
    component: () => import('@/components/AppLayout.vue'),
    children: [
      { path: '', name: 'Dashboard', component: () => import('@/views/Dashboard.vue') },
      { path: 'projects', name: 'Projects', component: () => import('@/views/Projects.vue') },
      { path: 'scans', name: 'Scans', component: () => import('@/views/Scans.vue') },
      { path: 'scans/:id', name: 'ScanDetail', component: () => import('@/views/ScanDetail.vue') },
      { path: 'assets', name: 'Assets', component: () => import('@/views/Assets.vue') },
      { path: 'assets/:id', name: 'AssetDetail', component: () => import('@/views/AssetDetail.vue') },
      { path: 'vulnerabilities', name: 'Vulnerabilities', component: () => import('@/views/Vulnerabilities.vue') },
      { path: 'web-findings', name: 'WebFindings', component: () => import('@/views/WebFindings.vue') },
      { path: 'templates', name: 'Templates', component: () => import('@/views/Templates.vue') },
      { path: 'system', name: 'System', component: () => import('@/views/System.vue') },
    ],
  },
]

export default createRouter({
  history: createWebHistory(),
  routes,
})
