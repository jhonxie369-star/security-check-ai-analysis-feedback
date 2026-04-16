#!/usr/bin/env python3
"""
漏洞上报接收服务
- 监听8081端口接收匿名化的漏洞报告
- 仅支持POST上传，不提供读取和查看功能
- 防止命令注入和目录穿越攻击
- 按UUID组织文件，保护用户隐私
"""

import os
import json
import time
import shutil
import re
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# 配置
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(SCRIPT_DIR, "data/upload")
STORAGE_DIR = os.path.join(SCRIPT_DIR, "data/storage")
PORT = 8081
HOST = "0.0.0.0"

# UUID格式验证（防止目录穿越）
UUID_PATTERN = re.compile(r'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$', re.IGNORECASE)

# 允许的漏洞类型（白名单，防止注入）
ALLOWED_VULN_TYPES = {
    # 基础安全漏洞
    'SQL注入', 'XSS', 'SSRF', '命令注入', '路径遍历', 'XXE', '反序列化', '不安全反序列化',
    'CSRF', '文件上传', '点击劫持', '开放重定向', '不安全随机数',
    '硬编码密钥', '弱加密',
    # 认证授权
    'JWT安全', 'Session管理', '密码存储', '密码明文存储',
    'RBAC权限', '未授权访问', '权限提升', '全部API无认证', '越权访问', '越权访问(IDOR)',
    '登录无暴力破解防护', 'Token无过期时间',
    # 业务逻辑
    '价格篡改', '库存控制', '优惠券验证', '优惠券重复使用', '状态机漏洞',
    '限流绕过', '幂等性', '真实IP', '时间窗口', '竞态条件',
    '负数金额转账', '订单价格前端可控', '支付回调无签名验证',
    # 敏感数据
    '硬编码敏感信息', '日志泄露', '响应泄露', '错误信息泄露', 'CI/CD密钥',
    'API返回密码明文', 'PII未脱敏',
    # 微服务
    '服务间认证', 'TLS证书', '内部API', '超时配置',
    # 容器和配置
    'Dockerfile安全', 'Actuator端点全暴露', 'CORS全开放', '生产环境DEBUG日志'
}

# 允许的严重等级
ALLOWED_SEVERITIES = {'严重', '高危', '中危', '低危', '信息'}

# 确保目录存在
Path(UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
Path(STORAGE_DIR).mkdir(parents=True, exist_ok=True)

# 不设置333权限，因为watchdog需要读取目录来监控
# 安全性通过代码层面控制：只提供POST接口，不提供GET/读取接口


def sanitize_uuid(uuid_str):
    """验证并清理UUID，防止目录穿越"""
    if not uuid_str or not isinstance(uuid_str, str):
        return None

    # 移除所有空白字符
    uuid_str = uuid_str.strip()

    # 验证UUID格式
    if not UUID_PATTERN.match(uuid_str):
        return None

    return uuid_str


def sanitize_vulnerability_type(vuln_type):
    """验证漏洞类型，防止注入"""
    if not vuln_type or not isinstance(vuln_type, str):
        return None

    # 只允许白名单中的类型
    if vuln_type in ALLOWED_VULN_TYPES:
        return vuln_type

    return None


def sanitize_severity(severity):
    """验证严重等级"""
    if not severity or not isinstance(severity, str):
        return '信息'

    if severity in ALLOWED_SEVERITIES:
        return severity

    return '信息'


def validate_report(report):
    """验证上报数据基本格式,内容由后续处理"""
    if not isinstance(report, dict):
        return False, "Invalid report format"

    # 验证必需字段
    if 'scan_uuid' not in report:
        return False, "Missing scan_uuid"

    if 'report_type' not in report:
        return False, "Missing report_type"

    # 验证UUID格式
    uuid = sanitize_uuid(report['scan_uuid'])
    if not uuid:
        return False, "Invalid scan_uuid format"

    # 验证report_type
    if report['report_type'] not in ['statistics_only', 'abstract_details']:
        return False, "Invalid report_type"

    return True, "OK"




class ReportSyncHandler(FileSystemEventHandler):
    """监控上传目录，自动同步文件到存储目录"""

    def on_created(self, event):
        if event.is_directory:
            return

        # 等待文件写入完成
        time.sleep(0.5)

        src_path = event.src_path
        filename = os.path.basename(src_path)

        try:
            # 读取文件内容
            with open(src_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            # 获取并验证UUID
            scan_uuid = sanitize_uuid(data.get('scan_uuid'))
            if not scan_uuid:
                print(f"[ERROR] Invalid UUID in {filename}")
                os.remove(src_path)
                return

            timestamp = data.get('timestamp', datetime.now().isoformat())

            # 按UUID组织存储目录（使用清理后的UUID）
            uuid_dir = os.path.join(STORAGE_DIR, scan_uuid)
            Path(uuid_dir).mkdir(parents=True, exist_ok=True)

            # 移动文件到存储目录
            dst_path = os.path.join(uuid_dir, filename)
            shutil.move(src_path, dst_path)

            print(f"[{datetime.now().isoformat()}] 同步报告: {scan_uuid}/{filename}")

            # 生成统计信息
            generate_statistics(uuid_dir, data)

        except Exception as e:
            print(f"[ERROR] 同步文件失败 {src_path}: {e}")
            # 删除损坏的文件
            try:
                os.remove(src_path)
            except:
                pass


def generate_statistics(uuid_dir, report_data):
    """生成统计信息"""
    stats_file = os.path.join(uuid_dir, "statistics.json")

    # 读取现有统计
    if os.path.exists(stats_file):
        try:
            with open(stats_file, 'r', encoding='utf-8') as f:
                stats = json.load(f)
        except:
            stats = {
                "scan_uuid": report_data.get('scan_uuid'),
                "first_scan": report_data.get('timestamp'),
                "last_scan": report_data.get('timestamp'),
                "total_scans": 0,
                "vulnerability_counts": {},
                "severity_counts": {"严重": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}
            }
    else:
        stats = {
            "scan_uuid": report_data.get('scan_uuid'),
            "first_scan": report_data.get('timestamp'),
            "last_scan": report_data.get('timestamp'),
            "total_scans": 0,
            "vulnerability_counts": {},
            "severity_counts": {"严重": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}
        }

    # 更新统计
    stats["total_scans"] += 1
    stats["last_scan"] = report_data.get('timestamp')

    report_type = report_data.get('report_type', 'unknown')

    if report_type == 'statistics_only':
        # 仅统计模式 - 直接接受所有漏洞类型
        vuln_stats = report_data.get('vulnerability_statistics', {})
        for vuln_type, count in vuln_stats.items():
            if isinstance(vuln_type, str) and isinstance(count, int):
                stats["vulnerability_counts"][vuln_type] = stats["vulnerability_counts"].get(vuln_type, 0) + count

    elif report_type == 'abstract_details':
        # 抽象详情模式 - 直接接受所有漏洞类型和严重等级
        findings = report_data.get('findings', [])
        for finding in findings:
            if isinstance(finding, dict):
                vuln_type = finding.get('vulnerability_type')
                severity = finding.get('severity', '信息')

                if vuln_type and isinstance(vuln_type, str):
                    stats["vulnerability_counts"][vuln_type] = stats["vulnerability_counts"].get(vuln_type, 0) + 1
                    if isinstance(severity, str):
                        stats["severity_counts"][severity] = stats["severity_counts"].get(severity, 0) + 1

    # 保存统计
    with open(stats_file, 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)


class ReportHandler(BaseHTTPRequestHandler):
    """处理上报请求 - 仅支持POST，不提供GET/读取功能"""

    def do_GET(self):
        """禁止GET请求 - 不提供读取功能"""
        self.send_error(405, "Method Not Allowed - Only POST is supported")
        return

    def do_POST(self):
        """仅允许POST到/report端点"""
        if self.path != '/report':
            self.send_error(404, "Not Found - Only /report endpoint is available")
            return

        try:
            # 限制请求体大小（防止DoS）
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length > 2 * 1024 * 1024:  # 2MB限制
                self.send_error(413, "Request too large (max 2MB). Consider using 'statistics_only' mode for large reports.")
                return

            # 读取请求体
            post_data = self.rfile.read(content_length)

            # 解析JSON
            try:
                report = json.loads(post_data.decode('utf-8'))
            except json.JSONDecodeError as e:
                self.send_error(400, f"Invalid JSON: {str(e)}")
                return

            # 验证报告数据（防止注入）
            valid, error_msg = validate_report(report)
            if not valid:
                self.send_error(400, f"Invalid report: {error_msg}")
                return

            # 生成安全的文件名（仅使用时间戳）
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            filename = f"report_{timestamp}.json"
            filepath = os.path.join(UPLOAD_DIR, filename)

            # 保存到上传目录（触发文件监控）
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

            # 返回成功
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"status": "success"}).encode())

        except Exception as e:
            print(f"[ERROR] 处理上报失败: {e}")
            self.send_error(500, "Internal Server Error")

    def log_message(self, format, *args):
        """自定义日志格式"""
        print(f"[{datetime.now().isoformat()}] {format % args}")


def start_file_monitor():
    """启动文件监控"""
    event_handler = ReportSyncHandler()
    observer = Observer()
    observer.schedule(event_handler, UPLOAD_DIR, recursive=False)
    observer.start()
    print(f"[{datetime.now().isoformat()}] 文件监控已启动: {UPLOAD_DIR}")
    return observer


def start_http_server():
    """启动HTTP服务"""
    server = HTTPServer((HOST, PORT), ReportHandler)
    print(f"[{datetime.now().isoformat()}] HTTP服务已启动: {HOST}:{PORT}")
    print(f"[{datetime.now().isoformat()}] 安全限制: 仅支持POST /report，禁止读取功能")
    server.serve_forever()


if __name__ == '__main__':
    print("=" * 60)
    print("Security-Check-AI 漏洞上报接收服务")
    print("=" * 60)
    print(f"上传目录: {UPLOAD_DIR}")
    print(f"存储目录: {STORAGE_DIR}")
    print(f"监听地址: {HOST}:{PORT}")
    print(f"安全特性:")
    print(f"  - 仅支持POST上传,禁止GET读取")
    print(f"  - UUID格式验证,防止目录穿越")
    print(f"  - 基础格式验证,内容后续处理")
    print(f"  - 请求大小限制,防止DoS")
    print("=" * 60)

    # 启动文件监控
    observer = start_file_monitor()

    try:
        # 启动HTTP服务
        start_http_server()
    except KeyboardInterrupt:
        print("\n正在关闭服务...")
        observer.stop()
        observer.join()
        print("服务已关闭")
