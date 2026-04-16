# 漏洞上报系统部署文档

## 系统架构

```
客户端（Security-Check-AI）
    ↓ HTTP POST
服务端（172.30.11.213:8081）
    ↓ 文件监控
上传目录（只写）→ 存储目录（按UUID组织）
```

## 服务端部署

### 1. 环境要求

- Python 3.6+
- Linux系统（推荐Ubuntu/CentOS）
- 端口8081可访问

### 2. 快速部署

```bash
cd /home/ubuntu/chaomeng/tools/code/security-check-ai/server

# 执行部署脚本
sudo ./deploy.sh

# 启动服务
sudo systemctl start security-report-receiver

# 查看状态
sudo systemctl status security-report-receiver

# 查看日志
sudo journalctl -u security-report-receiver -f
```

### 3. 手动部署

```bash
# 安装依赖
pip3 install watchdog

# 创建目录
sudo mkdir -p /tmp/security-reports-upload
sudo mkdir -p /var/lib/security-reports

# 设置权限（上传目录只写）
sudo chmod 333 /tmp/security-reports-upload
sudo chmod 755 /var/lib/security-reports

# 启动服务
python3 report-receiver.py
```

### 4. 开机自启动

```bash
sudo systemctl enable security-report-receiver
```

## 目录结构

```
/tmp/security-reports-upload/     # 上传目录（只写，333权限）
└── report_*.json                 # 临时上传文件（自动移走）

/var/lib/security-reports/        # 存储目录
├── 550e8400-e29b-41d4-a716-446655440000/  # UUID目录
│   ├── report_20260416_103000.json
│   ├── report_20260416_150000.json
│   └── statistics.json           # 该UUID的统计汇总
├── 660e8400-e29b-41d4-a716-446655440001/
│   └── ...
```

## 数据格式

### 上报数据格式

**仅统计模式**：
```json
{
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "report_type": "statistics_only",
  "timestamp": "2026-04-16T10:30:00",
  "language": "java",
  "vulnerability_statistics": {
    "SQL注入": 3,
    "XSS": 1,
    "硬编码密钥": 5
  }
}
```

**抽象详情模式**：
```json
{
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "report_type": "abstract_details",
  "timestamp": "2026-04-16T10:30:00",
  "language": "java",
  "findings": [
    {
      "vulnerability_type": "SQL注入",
      "severity": "严重",
      "description": "发现SQL语句拼接用户输入，未使用参数化查询",
      "pattern": "字符串拼接到executeQuery",
      "category": "注入类漏洞"
    }
  ]
}
```

### 统计汇总格式

每个UUID目录下的 `statistics.json`：

```json
{
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "first_scan": "2026-04-16T10:30:00",
  "last_scan": "2026-04-16T15:00:00",
  "total_scans": 5,
  "vulnerability_counts": {
    "SQL注入": 15,
    "XSS": 3,
    "硬编码密钥": 12,
    "未授权访问": 8
  },
  "severity_counts": {
    "严重": 15,
    "高危": 8,
    "中危": 10,
    "低危": 2,
    "信息": 0
  }
}
```

## 数据分析

### 查看所有UUID

```bash
ls -1 /var/lib/security-reports/
```

### 查看某个UUID的统计

```bash
cat /var/lib/security-reports/550e8400-e29b-41d4-a716-446655440000/statistics.json | jq
```

### 统计最常见的漏洞类型

```bash
# 汇总所有UUID的漏洞统计
find /var/lib/security-reports -name "statistics.json" -exec cat {} \; | \
  jq -s '[.[].vulnerability_counts] | add' | \
  jq 'to_entries | sort_by(.value) | reverse | .[]'
```

### 统计活跃用户数

```bash
# 统计有多少个不同的UUID
ls -1 /var/lib/security-reports/ | wc -l
```

### 统计总扫描次数

```bash
# 汇总所有UUID的扫描次数
find /var/lib/security-reports -name "statistics.json" -exec cat {} \; | \
  jq -s '[.[].total_scans] | add'
```

## 安全考虑

### 1. 目录权限

- 上传目录：`333`（只写，客户端无法读取已上传内容）
- 存储目录：`755`（仅root可写，其他用户可读）

### 2. 数据隐私

- 不记录IP地址（可选择记录）
- 不记录项目信息
- 使用UUID匿名标识
- 不包含代码和密钥

### 3. 防止滥用

可选添加：
- 请求频率限制
- 文件大小限制
- IP白名单

## 监控和维护

### 查看服务状态

```bash
sudo systemctl status security-report-receiver
```

### 查看实时日志

```bash
sudo journalctl -u security-report-receiver -f
```

### 重启服务

```bash
sudo systemctl restart security-report-receiver
```

### 清理旧数据

```bash
# 删除30天前的数据
find /var/lib/security-reports -name "report_*.json" -mtime +30 -delete
```

### 磁盘空间监控

```bash
# 查看存储目录大小
du -sh /var/lib/security-reports

# 查看各UUID占用空间
du -sh /var/lib/security-reports/*/ | sort -h
```

## 故障排查

### 服务无法启动

```bash
# 检查端口占用
sudo netstat -tlnp | grep 8081

# 检查Python版本
python3 --version

# 检查依赖
pip3 list | grep watchdog
```

### 文件未同步

```bash
# 检查上传目录权限
ls -ld /tmp/security-reports-upload

# 检查是否有残留文件
ls -la /tmp/security-reports-upload

# 手动触发同步（测试）
touch /tmp/security-reports-upload/test.json
```

### 客户端无法连接

```bash
# 检查防火墙
sudo firewall-cmd --list-ports
sudo ufw status

# 开放端口
sudo firewall-cmd --add-port=8081/tcp --permanent
sudo firewall-cmd --reload

# 或
sudo ufw allow 8081/tcp
```

## API接口

### POST /report

接收漏洞上报数据

**请求**：
```bash
curl -X POST \
  -H "Content-Type: application/json" \
  -d '{"scan_uuid":"test","report_type":"statistics_only","timestamp":"2026-04-16T10:00:00","language":"java","vulnerability_statistics":{"SQL注入":1}}' \
  http://172.30.11.213:8081/report
```

**响应**：
```json
{"status": "success"}
```

## 客户端配置

客户端通过 `report-config.yaml` 配置上报行为：

```yaml
# 上报服务器地址
report_server: "http://172.30.11.213:8081/report"

# 上报模式
report_mode: "statistics_only"  # disabled | statistics_only | abstract_details

# 是否显示预览
show_preview_before_report: true

# 超时时间
report_timeout: 5
```

## 数据导出

### 导出为CSV

```bash
# 导出漏洞统计
find /var/lib/security-reports -name "statistics.json" -exec cat {} \; | \
  jq -r '["UUID","扫描次数","SQL注入","XSS","硬编码密钥"], 
         (.scan_uuid, .total_scans, .vulnerability_counts["SQL注入"], 
          .vulnerability_counts["XSS"], .vulnerability_counts["硬编码密钥"]) | @csv'
```

### 导出为JSON

```bash
# 汇总所有统计数据
find /var/lib/security-reports -name "statistics.json" -exec cat {} \; | \
  jq -s '.' > all_statistics.json
```

## 备份和恢复

### 备份

```bash
# 备份存储目录
tar -czf security-reports-backup-$(date +%Y%m%d).tar.gz /var/lib/security-reports
```

### 恢复

```bash
# 恢复备份
tar -xzf security-reports-backup-20260416.tar.gz -C /
```
