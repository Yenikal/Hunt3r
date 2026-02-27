# Hunt3r — 企业资产攻击面风险管理系统

Hunt3r 是一款面向企业的主动资产发现与漏洞风险管理平台，集成资产探测（gogo）、指纹识别、POC 漏洞检测（Nuclei）、Web 爬取与 PII 泄露检测，并提供完整的 REST API 与可视化前端。

## 功能概览

- **资产发现**：基于 [gogo](https://github.com/chainreactors/gogo) 的自动化网络扫描，支持端口、服务、指纹识别
- **漏洞扫描**：集成 [Nuclei](https://github.com/projectdiscovery/nuclei)，支持社区模板与自定义模板
- **Web 爬取**：自动爬取目标站点，检测敏感文件暴露与 PII 泄露（手机号、邮箱、身份证等）
- **Webhook 通知**：扫描完成/失败、发现高危漏洞时自动推送到 Rocket.Chat / Slack
- **多扫描类型**：支持纯发现、纯漏洞扫描、全流程（发现→漏洞扫描）
- **资产范围控制**：基于 CIDR 的目标范围校验，防止越界扫描
- **漏洞生命周期**：支持 open → confirmed → mitigated / false_positive / accepted_risk 状态流转
- **导出**：资产与漏洞支持 JSON / CSV / SARIF 格式导出
- **Docker 部署**：单容器部署，SQLite 存储，开箱即用

## 快速开始

### Docker 部署（推荐）

```bash
# 1. 复制并配置环境变量
cp .env.example .env
# 编辑 .env，设置一个安全的 API_KEY 和正确的路径

# 2. 启动
docker-compose up -d

# 3. 验证健康状态
curl http://localhost:8000/api/v1/system/health
```

### 本地开发

```bash
# 安装依赖
pip install -r requirements.txt

# 执行数据库迁移
alembic upgrade head

# 启动服务
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

前端开发模式：

```bash
cd frontend
npm install
npm run dev
```

## API 认证

除 `/api/v1/system/health` 外，所有接口均需在请求头中携带 API Key：

```bash
curl -H "X-API-Key: your-api-key" http://localhost:8000/api/v1/projects/
```

## 典型使用流程

```bash
API_KEY="your-api-key"
BASE="http://localhost:8000/api/v1"

# 1. 创建项目（指定扫描范围）
curl -X POST $BASE/projects/ \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d '{"name": "内网测试", "scope_cidrs": ["192.168.1.0/24"]}'

# 2. 发起全量扫描（资产发现 + 漏洞扫描）
curl -X POST $BASE/scans/ \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d '{"project_id": 1, "scan_type": "full", "targets": ["192.168.1.0/24"]}'

# 3. 查询扫描进度
curl -H "X-API-Key: $API_KEY" $BASE/scans/1/status

# 4. 查看发现的资产
curl -H "X-API-Key: $API_KEY" "$BASE/assets/?project_id=1"

# 5. 查看高危漏洞
curl -H "X-API-Key: $API_KEY" \
  "$BASE/vulnerabilities/?project_id=1&severity=high&severity=critical"

# 6. 导出漏洞报告（SARIF 格式）
curl -H "X-API-Key: $API_KEY" \
  "$BASE/vulnerabilities/export?format=sarif" -o report.sarif.json
```

## API 接口一览

### 系统
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/system/health` | 健康检查（无需认证） |
| GET | `/api/v1/system/metrics` | 系统统计数据 |
| POST | `/api/v1/system/binaries/update` | 重新下载二进制工具 |
| POST | `/api/v1/system/templates/update` | 更新 Nuclei 社区模板 |
| GET | `/api/v1/system/webhooks` | Webhook 配置列表 |
| POST | `/api/v1/system/webhooks` | 创建 Webhook |
| PUT | `/api/v1/system/webhooks/{id}` | 更新 Webhook |
| DELETE | `/api/v1/system/webhooks/{id}` | 删除 Webhook |
| POST | `/api/v1/system/webhooks/{id}/test` | 发送测试消息 |

### 项目
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/projects/` | 项目列表 |
| POST | `/api/v1/projects/` | 创建项目 |
| GET | `/api/v1/projects/{id}` | 项目详情 |
| PUT | `/api/v1/projects/{id}` | 更新项目 |
| DELETE | `/api/v1/projects/{id}` | 删除项目 |

### 扫描
| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/v1/scans/` | 创建并排队扫描 |
| GET | `/api/v1/scans/` | 扫描列表 |
| GET | `/api/v1/scans/{id}` | 扫描详情 |
| GET | `/api/v1/scans/{id}/status` | 扫描状态轮询 |
| GET | `/api/v1/scans/{id}/logs` | 实时日志 |
| POST | `/api/v1/scans/{id}/cancel` | 取消扫描 |
| POST | `/api/v1/scans/{id}/rerun` | 重新扫描 |
| DELETE | `/api/v1/scans/{id}` | 删除扫描记录 |

### 资产
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/assets/` | 资产列表（支持筛选） |
| GET | `/api/v1/assets/{id}` | 资产详情（含端口、服务） |
| GET | `/api/v1/assets/{id}/vulnerabilities` | 资产相关漏洞 |
| GET | `/api/v1/assets/export` | 导出 CSV / JSON |

### 漏洞
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/vulnerabilities/` | 漏洞列表 |
| GET | `/api/v1/vulnerabilities/{id}` | 漏洞详情（含请求/响应证据） |
| PUT | `/api/v1/vulnerabilities/{id}/status` | 更新漏洞状态 |
| GET | `/api/v1/vulnerabilities/summary` | 按严重程度汇总 |
| GET | `/api/v1/vulnerabilities/export` | 导出 JSON / CSV / SARIF |
| GET | `/api/v1/vulnerabilities/cve/{cve_id}` | 跨项目 CVE 搜索 |

### Web 爬取结果
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/web-findings/` | 爬取结果列表 |
| GET | `/api/v1/web-findings/summary` | 汇总统计 |
| GET | `/api/v1/web-findings/{id}` | 详情 |
| PUT | `/api/v1/web-findings/{id}/status` | 更新处置状态 |

### 模板
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/templates/` | 模板列表 |
| GET | `/api/v1/templates/{id}` | 模板详情 |
| POST | `/api/v1/templates/upload` | 上传自定义模板 |
| POST | `/api/v1/templates/reindex` | 重建模板索引 |

## 扫描类型

| 类型 | 说明 |
|------|------|
| `discovery` | 仅资产发现（gogo 探测） |
| `vuln_scan` | 仅漏洞扫描（Nuclei，直接对目标执行） |
| `full` | 全量：资产发现 → 漏洞扫描 |
| `web_crawl` | Web 爬取：敏感文件与 PII 泄露检测 |

## Webhook 通知

支持向任意 Slack / Rocket.Chat Incoming Webhook 推送通知，触发事件：

| 事件 | 触发时机 |
|------|---------|
| `scan_completed` | 扫描成功完成 |
| `scan_failed` | 扫描异常终止 |
| `vuln_critical` | 发现 Critical / High 级漏洞 |

## 环境变量

完整配置见 `.env.example`，关键变量：

| 变量 | 说明 |
|------|------|
| `API_KEY` | 接口认证密钥（必填，建议随机生成） |
| `DATABASE_URL` | SQLite 数据库路径 |
| `BINARIES_DIR` | gogo / nuclei 二进制存放目录 |
| `TEMPLATES_DIR` | Nuclei 社区模板目录 |
| `CUSTOM_TEMPLATES_DIR` | 自定义模板目录 |
| `MAX_CONCURRENT_SCANS` | 最大并发扫描数（默认 3） |
| `GOGO_TIMEOUT_SECONDS` | gogo 超时（默认 7200s） |
| `NUCLEI_TIMEOUT_SECONDS` | Nuclei 超时（默认 14400s） |
| `AUTO_DOWNLOAD_BINARIES_ON_STARTUP` | 启动时自动下载工具（默认 true） |

## 系统架构

```
Hunt3r
├── API 层（FastAPI REST 接口 + API Key 认证）
├── 任务管理器（asyncio Queue + Semaphore，进程内单例）
│   └── 扫描 Worker
│       └── 扫描编排器（Orchestrator）
│           ├── gogo Runner → Parser → 资产入库（Upsert）
│           ├── Nuclei Runner → Parser → 漏洞入库（去重）
│           └── WebCrawler → PII 检测 → Web Findings 入库
├── Webhook 服务（fire-and-forget 通知）
└── SQLite（async SQLAlchemy）
```

> 注意：服务使用 `--workers 1` 单进程模式，任务管理器为进程内单例。如需横向扩展，可替换为 Celery + Redis。

## Docker 数据卷

| 卷名 | 容器内路径 | 内容 |
|------|-----------|------|
| `hunt3r_data` | `/app/data` | SQLite 数据库 |
| `hunt3r_binaries` | `/app/binaries` | gogo + nuclei 二进制 |
| `hunt3r_templates` | `/app/templates` | Nuclei 模板 |
| `hunt3r_logs` | `/app/logs` | 扫描日志 |

## License

MIT
