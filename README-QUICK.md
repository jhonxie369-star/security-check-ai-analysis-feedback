# Security-Check-AI 反馈服务端

漏洞上报接收服务，用于收集匿名化的漏洞统计数据。

## 功能

- 监听8081端口接收漏洞上报
- 上传目录只写不读（333权限）
- 自动同步到存储目录
- 按UUID组织数据
- 自动生成统计汇总

## 快速部署

```bash
# 执行部署脚本
sudo ./deploy.sh

# 启动服务
sudo systemctl start security-report-receiver

# 查看状态
sudo systemctl status security-report-receiver

# 查看日志
sudo journalctl -u security-report-receiver -f
```

## 目录结构

```
/tmp/security-reports-upload/     # 上传目录（只写）
/var/lib/security-reports/        # 存储目录
├── {uuid1}/
│   ├── report_*.json
│   └── statistics.json
├── {uuid2}/
│   └── ...
```

## 数据格式

### 仅统计模式
```json
{
  "scan_uuid": "550e8400-...",
  "report_type": "statistics_only",
  "vulnerability_statistics": {
    "SQL注入": 3,
    "XSS": 1
  }
}
```

### 抽象详情模式
```json
{
  "scan_uuid": "550e8400-...",
  "report_type": "abstract_details",
  "findings": [{
    "vulnerability_type": "SQL注入",
    "severity": "严重",
    "description": "发现SQL拼接，未使用参数化查询"
  }]
}
```

## 数据分析

```bash
# 查看所有UUID
ls -1 /var/lib/security-reports/

# 查看某个UUID的统计
cat /var/lib/security-reports/{uuid}/statistics.json | jq

# 统计最常见漏洞
find /var/lib/security-reports -name "statistics.json" -exec cat {} \; | \
  jq -s '[.[].vulnerability_counts] | add' | \
  jq 'to_entries | sort_by(.value) | reverse'
```

## 详细文档

参见 [README.md](README.md)

## 隐私保护

- 不记录IP地址
- 不包含代码片段
- 不包含密钥信息
- 使用UUID匿名标识
- 数据仅用于改进工具
