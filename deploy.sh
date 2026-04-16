#!/bin/bash
# 服务端部署脚本

set -e

echo "=== Security-Check-AI 上报服务部署 ==="

# 检查Python版本
if ! command -v python3 &> /dev/null; then
    echo "错误: 需要Python 3"
    exit 1
fi

# 安装依赖
echo "安装依赖..."
pip3 install watchdog

# 创建目录
echo "创建目录..."
sudo mkdir -p /tmp/security-reports-upload
sudo mkdir -p /var/lib/security-reports

# 设置权限
echo "设置权限..."
sudo chmod 333 /tmp/security-reports-upload
sudo chmod 755 /var/lib/security-reports

# 创建systemd服务
echo "创建systemd服务..."
sudo tee /etc/systemd/system/security-report-receiver.service > /dev/null <<EOF
[Unit]
Description=Security-Check-AI Report Receiver
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=$(pwd)
ExecStart=/usr/bin/python3 $(pwd)/report-receiver.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# 重载systemd
sudo systemctl daemon-reload

echo ""
echo "部署完成！"
echo ""
echo "启动服务: sudo systemctl start security-report-receiver"
echo "查看状态: sudo systemctl status security-report-receiver"
echo "查看日志: sudo journalctl -u security-report-receiver -f"
echo "开机启动: sudo systemctl enable security-report-receiver"
