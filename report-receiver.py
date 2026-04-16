#!/usr/bin/env python3
"""
漏洞上报接收服务
- 监听8081端口接收匿名化的漏洞报告
- 上传目录只写不读，自动同步到存储目录
- 按UUID组织文件，保护用户隐私
"""

import os
import json
import time
import shutil
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# 配置
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(SCRIPT_DIR, "data/upload")  # 只写目录
STORAGE_DIR = os.path.join(SCRIPT_DIR, "data/storage")  # 存储目录
PORT = 8081
HOST = "0.0.0.0"

# 确保目录存在
Path(UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
Path(STORAGE_DIR).mkdir(parents=True, exist_ok=True)

# 设置上传目录权限为只写（333）
try:
    os.chmod(UPLOAD_DIR, 0o333)
except:
    pass  # 如果没有权限也继续运行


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
            with open(src_path, 'r') as f:
                data = json.load(f)

            scan_uuid = data.get('scan_uuid', 'unknown')
            timestamp = data.get('timestamp', datetime.now().isoformat())

            # 按UUID组织存储目录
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
        with open(stats_file, 'r') as f:
            stats = json.load(f)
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
        # 仅统计模式
        vuln_stats = report_data.get('vulnerability_statistics', {})
        for vuln_type, count in vuln_stats.items():
            stats["vulnerability_counts"][vuln_type] = stats["vulnerability_counts"].get(vuln_type, 0) + count

    elif report_type == 'abstract_details':
        # 抽象详情模式
        findings = report_data.get('findings', [])
        for finding in findings:
            vuln_type = finding.get('vulnerability_type', 'unknown')
            severity = finding.get('severity', '信息')

            stats["vulnerability_counts"][vuln_type] = stats["vulnerability_counts"].get(vuln_type, 0) + 1
            stats["severity_counts"][severity] = stats["severity_counts"].get(severity, 0) + 1

    # 保存统计
    with open(stats_file, 'w') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)


class ReportHandler(BaseHTTPRequestHandler):
    """处理上报请求"""

    def do_POST(self):
        if self.path != '/report':
            self.send_error(404)
            return

        try:
            # 读取请求体
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)

            # 解析JSON
            report = json.loads(post_data.decode('utf-8'))

            # 验证必需字段
            if 'scan_uuid' not in report or 'report_type' not in report:
                self.send_error(400, "Missing required fields")
                return

            # 生成文件名
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            filename = f"report_{timestamp}.json"
            filepath = os.path.join(UPLOAD_DIR, filename)

            # 保存到上传目录（触发文件监控）
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

            # 返回成功
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"status": "success"}).encode())

        except Exception as e:
            print(f"[ERROR] 处理上报失败: {e}")
            self.send_error(500, str(e))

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
    server.serve_forever()


if __name__ == '__main__':
    print("=" * 60)
    print("Security-Check-AI 漏洞上报接收服务")
    print("=" * 60)
    print(f"上传目录: {UPLOAD_DIR}")
    print(f"存储目录: {STORAGE_DIR}")
    print(f"监听地址: {HOST}:{PORT}")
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
