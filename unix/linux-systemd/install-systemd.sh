#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 sudo 运行: sudo bash install-systemd.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
install -m 755 "$SCRIPT_DIR/sshvpndirect" /usr/local/bin/sshvpndirect
install -m 755 "$SCRIPT_DIR/hev-socks5-tunnel" /usr/local/bin/hev-socks5-tunnel
mkdir -p /etc/sshvpndirect
chmod 700 /etc/sshvpndirect

if [ ! -f /etc/sshvpndirect/config.json ]; then
  install -m 600 "$SCRIPT_DIR/config.example.json" /etc/sshvpndirect/config.json
  echo "已创建模板配置: /etc/sshvpndirect/config.json (权限 600)"
else
  echo "保留已有配置: /etc/sshvpndirect/config.json"
fi

install -m 644 "$SCRIPT_DIR/sshvpndirect.service" /etc/systemd/system/sshvpndirect.service
systemctl daemon-reload

echo ""
echo "安装完成！接下来执行："
echo "  1. 编辑配置: sudo nano /etc/sshvpndirect/config.json"
echo "  2. 启动并设为开机自启: sudo systemctl enable --now sshvpndirect"
echo "  3. 查看实时日志与本地面板地址: journalctl -u sshvpndirect -f"
