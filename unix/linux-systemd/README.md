# SshVpnDirect (Linux systemd 服务版) v1.4.0

## 快速安装为 systemd 服务
```bash
sudo bash install-systemd.sh
sudo nano /etc/sshvpndirect/config.json   # 填入 SSH 服务器、私钥/密码、bypassChina、socksOnly 等
sudo systemctl enable --now sshvpndirect
journalctl -u sshvpndirect -f
```

## 常用运维命令
- 查看状态：`systemctl status sshvpndirect`
- 重启服务：`sudo systemctl restart sshvpndirect`
- 停止并自动恢复路由与 `/etc/resolv.conf`：`sudo systemctl stop sshvpndirect`
- 查看本地 Web 控制面板 URL（带一次性 token）：`journalctl -u sshvpndirect | grep 控制面板`
- 如只需本地代理（不建 TUN），在 `config.json` 中把 `"socksOnly": true` 即可同时监听 `SOCKS5 :10808` 与 `HTTP :10809`。
