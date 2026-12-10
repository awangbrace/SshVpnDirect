#!/usr/bin/env bash
# SshVpnDirect - Server-side Linux SSH & TCP BBR Optimization Script
# Safe to run on both bare-metal/VM Linux hosts and Docker containers.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 或 sudo 运行: sudo bash optimize-ssh-server.sh"
  exit 1
fi

IN_CONTAINER=0
if [ -f "/.dockerenv" ] || grep -qaE "docker|containerd|kubepods" /proc/1/cgroup 2>/dev/null; then
  IN_CONTAINER=1
fi

echo "=== [1/3] 内核 TCP BBR 与缓冲区优化 ==="
if [ "$IN_CONTAINER" -eq 1 ]; then
  echo "检测到当前处于 Docker 容器内，跳过宿主机内核 sysctl 修改（请在宿主机执行本脚本开启 BBR，然后 docker restart 本容器）。"
  sysctl net.ipv4.tcp_congestion_control 2>/dev/null || true
else
  cat << 'EOF' > /etc/sysctl.d/99-ssh-vpn-bbr.conf
# SshVpnDirect: BBR + enlarged TCP buffers for long-fat SSH tunnels
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.ipv4.tcp_rmem = 4096 262144 67108864
net.ipv4.tcp_wmem = 4096 262144 67108864
# Keep cwnd across idle periods (VPN tunnels are bursty), probe PMTU for tunnels
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
EOF
  sysctl --system >/dev/null
  echo "当前拥塞控制算法: $(sysctl -n net.ipv4.tcp_congestion_control)"
fi

echo "=== [2/3] 优化 sshd 并发通道与加密套件 ==="
SSHD_TUNE=$(cat << 'EOF'
# Managed by SshVpnDirect optimize-ssh-server.sh
UseDNS no
AllowTcpForwarding yes
GatewayPorts no
MaxSessions 128
MaxStartups 100:30:200
Compression no
TCPKeepAlive yes
ClientAliveInterval 30
ClientAliveCountMax 3
Ciphers aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr
EOF
)

if [ -d /etc/ssh/sshd_config.d ] && grep -qE "^Include.*/etc/ssh/sshd_config\.d/\*\.conf" /etc/ssh/sshd_config 2>/dev/null; then
  printf "%s\n" "$SSHD_TUNE" > /etc/ssh/sshd_config.d/99-sshvpndirect.conf
  echo "已写入 /etc/ssh/sshd_config.d/99-sshvpndirect.conf"
else
  cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%Y%m%d%H%M%S)"
  if ! grep -q "SshVpnDirect optimize-ssh-server.sh" /etc/ssh/sshd_config; then
    printf "\n%s\n" "$SSHD_TUNE" >> /etc/ssh/sshd_config
    echo "已追加优化参数到 /etc/ssh/sshd_config（原配置已备份）"
  else
    echo "/etc/ssh/sshd_config 已包含 SshVpnDirect 优化片段，跳过重复写入"
  fi
fi

echo "=== [3/3] 校验 sshd 配置并平滑重载 ==="
sshd -t
echo "sshd -t 校验通过！"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl reload sshd 2>/dev/null || systemctl reload ssh
  echo "已通过 systemctl 平滑重载 sshd"
elif [ -f /run/sshd.pid ]; then
  kill -HUP "$(cat /run/sshd.pid)"
  echo "已向 sshd ($(cat /run/sshd.pid)) 发送 SIGHUP 重载配置"
elif command -v pidof >/dev/null 2>&1 && pidof sshd >/dev/null 2>&1; then
  MAIN_PID=$(pidof sshd | awk '{print $NF}')
  kill -HUP "$MAIN_PID"
  echo "已向 sshd ($MAIN_PID) 发送 SIGHUP 重载配置"
else
  echo "请手动重启 sshd 服务或重启容器使新配置生效。"
fi

echo "=== 优化完成！请保持当前终端不要关闭，先新开一个 SSH 会话验证登录正常。 ==="
