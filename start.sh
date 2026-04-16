#!/bin/bash
# Security-Check-AI 反馈服务管理脚本

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$SCRIPT_DIR/report-receiver.pid"
LOG_FILE="$SCRIPT_DIR/report-receiver.log"
PYTHON_SCRIPT="$SCRIPT_DIR/report-receiver.py"

# 检查服务状态
check_status() {
    if [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE")
        if ps -p "$PID" > /dev/null 2>&1; then
            echo "服务正在运行 (PID: $PID)"
            return 0
        else
            echo "PID文件存在但进程不存在，清理PID文件"
            rm -f "$PID_FILE"
            return 1
        fi
    else
        echo "服务未运行"
        return 1
    fi
}

# 启动服务
start() {
    if check_status > /dev/null 2>&1; then
        echo "服务已经在运行"
        check_status
        exit 1
    fi

    echo "启动反馈接收服务..."

    # 创建必要的目录
    mkdir -p /tmp/security-reports-upload 2>/dev/null || true
    mkdir -p /var/lib/security-reports 2>/dev/null || true

    # 设置权限（如果有权限的话）
    chmod 333 /tmp/security-reports-upload 2>/dev/null || true
    chmod 755 /var/lib/security-reports 2>/dev/null || true

    # 启动服务
    nohup python3 "$PYTHON_SCRIPT" > "$LOG_FILE" 2>&1 &
    PID=$!
    echo $PID > "$PID_FILE"

    sleep 2

    if ps -p "$PID" > /dev/null 2>&1; then
        echo "✓ 服务启动成功 (PID: $PID)"
        echo "  日志文件: $LOG_FILE"
        echo "  PID文件: $PID_FILE"
        echo ""
        echo "查看日志: tail -f $LOG_FILE"
    else
        echo "✗ 服务启动失败"
        rm -f "$PID_FILE"
        echo "查看日志获取错误信息: cat $LOG_FILE"
        exit 1
    fi
}

# 停止服务
stop() {
    # 先通过PID文件停止
    if [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE")
        if ps -p "$PID" > /dev/null 2>&1; then
            echo "停止服务 (PID: $PID)..."
            kill "$PID" 2>/dev/null

            # 等待进程结束
            for i in {1..5}; do
                if ! ps -p "$PID" > /dev/null 2>&1; then
                    break
                fi
                sleep 1
            done

            # 如果还没停止，强制kill
            if ps -p "$PID" > /dev/null 2>&1; then
                kill -9 "$PID" 2>/dev/null
            fi
        fi
        rm -f "$PID_FILE"
    fi

    # 查找所有report-receiver.py进程并杀死
    PIDS=$(ps aux | grep "[p]ython3.*report-receiver.py" | awk '{print $2}')
    if [ -n "$PIDS" ]; then
        echo "发现残留进程，清理中..."
        for pid in $PIDS; do
            echo "  杀死进程: $pid"
            kill -9 "$pid" 2>/dev/null
        done
    fi

    echo "✓ 服务已停止"
}

# 重启服务
restart() {
    echo "重启服务..."
    stop
    sleep 2
    start
}

# 查看日志
logs() {
    if [ -f "$LOG_FILE" ]; then
        tail -f "$LOG_FILE"
    else
        echo "日志文件不存在: $LOG_FILE"
        exit 1
    fi
}

# 查看状态
status() {
    check_status

    if [ -f "$LOG_FILE" ]; then
        echo ""
        echo "最近日志:"
        tail -n 20 "$LOG_FILE"
    fi
}

# 主逻辑
case "$1" in
    start)
        start
        ;;
    stop)
        stop
        ;;
    restart)
        restart
        ;;
    status)
        status
        ;;
    logs)
        logs
        ;;
    *)
        echo "Security-Check-AI 反馈服务管理"
        echo ""
        echo "用法: $0 {start|stop|restart|status|logs}"
        echo ""
        echo "命令:"
        echo "  start   - 启动服务"
        echo "  stop    - 停止服务"
        echo "  restart - 重启服务"
        echo "  status  - 查看状态"
        echo "  logs    - 查看实时日志"
        echo ""
        exit 1
        ;;
esac

exit 0
