//go:build linux || darwin

package main

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHPool maintains N parallel SSH connections with round-robin dialing and automatic
// background reconnection (exponential backoff) so transient network drops never tear down VPN/Proxy.
type SSHPool struct {
	targetAddr string
	sshCfg     *ssh.ClientConfig
	physIfIdx  uint32
	size       int
	label      string
	onLog      func(string, ...any)
	onState    func(alive, total int)

	mu           sync.RWMutex
	clients      []*ssh.Client
	reconnecting []bool
	rr           atomic.Uint64
	stopCh       chan struct{}
	closed       atomic.Bool
}

func NewSSHPool(targetAddr string, sshCfg *ssh.ClientConfig, physIfIdx uint32, size int, label string, onLog func(string, ...any), onState func(alive, total int)) (*SSHPool, error) {
	if size < 1 {
		size = 1
	}
	if size > 4 {
		size = 4
	}
	if label == "" {
		label = "SSH"
	}

	// Prefer fast hardware-accelerated ciphers (AES-GCM / ChaCha20)
	cfgCopy := *sshCfg
	cfgCopy.Config.SetDefaults()
	cfgCopy.Config.Ciphers = []string{
		"aes128-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
		"aes256-gcm@openssh.com",
		"aes128-ctr",
		"aes256-ctr",
	}

	p := &SSHPool{
		targetAddr:   targetAddr,
		sshCfg:       &cfgCopy,
		physIfIdx:    physIfIdx,
		size:         size,
		label:        label,
		onLog:        onLog,
		onState:      onState,
		clients:      make([]*ssh.Client, size),
		reconnecting: make([]bool, size),
		stopCh:       make(chan struct{}),
	}

	// Connect slot 0 synchronously first (validates credentials & TOFU host key)
	first, err := p.dialOne()
	if err != nil {
		return nil, err
	}
	p.clients[0] = first
	p.onLog("%s 隧道 #1 握手成功 (%s)", p.label, string(first.ServerVersion()))

	// Connect remaining pool slots concurrently in background
	if size > 1 {
		for i := 1; i < size; i++ {
			go p.reconnectSlot(i)
		}
	}

	go p.keepAliveLoop()
	return p, nil
}

// NewSSHPoolAsync creates an SSHPool that connects all slots in the background with
// exponential backoff, used when the peer endpoint is healthy and this endpoint should
// keep retrying independently without blocking startup.
func NewSSHPoolAsync(targetAddr string, sshCfg *ssh.ClientConfig, physIfIdx uint32, size int, label string, onLog func(string, ...any), onState func(alive, total int)) *SSHPool {
	if size < 1 {
		size = 1
	}
	if size > 4 {
		size = 4
	}
	if label == "" {
		label = "SSH"
	}
	cfgCopy := *sshCfg
	cfgCopy.Config.SetDefaults()
	cfgCopy.Config.Ciphers = []string{
		"aes128-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
		"aes256-gcm@openssh.com",
		"aes128-ctr",
		"aes256-ctr",
	}
	p := &SSHPool{
		targetAddr:   targetAddr,
		sshCfg:       &cfgCopy,
		physIfIdx:    physIfIdx,
		size:         size,
		label:        label,
		onLog:        onLog,
		onState:      onState,
		clients:      make([]*ssh.Client, size),
		reconnecting: make([]bool, size),
		stopCh:       make(chan struct{}),
	}
	for i := 0; i < size; i++ {
		go p.reconnectSlot(i)
	}
	go p.keepAliveLoop()
	return p
}

func (p *SSHPool) dialOne() (*ssh.Client, error) {
	dialer := &net.Dialer{
		Timeout:   12 * time.Second,
		KeepAlive: 15 * time.Second,
		Control:   bindSocketToInterface(p.physIfIdx),
	}
	rawConn, err := dialer.Dial("tcp4", p.targetAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, p.targetAddr, p.sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (p *SSHPool) Dial(network, addr string) (net.Conn, error) {
	if p.closed.Load() {
		return nil, fmt.Errorf("SSH pool closed")
	}
	startIdx := int(p.rr.Add(1) % uint64(p.size))
	var lastErr error

	for offset := 0; offset < p.size; offset++ {
		idx := (startIdx + offset) % p.size
		p.mu.RLock()
		cli := p.clients[idx]
		p.mu.RUnlock()
		if cli == nil {
			continue
		}
		conn, err := cli.Dial(network, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		// Quick health probe: if the underlying SSH transport is dead, trigger background reconnect
		if _, _, kaErr := cli.SendRequest("keepalive@openssh.com", false, nil); kaErr != nil {
			p.markDeadAndReconnect(idx, cli)
		}
	}
	if lastErr == nil {
		return nil, fmt.Errorf("所有 SSH 隧道正在重连中，请稍候")
	}
	return nil, lastErr
}

func (p *SSHPool) AliveCount() (int, int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	alive := 0
	for _, c := range p.clients {
		if c != nil {
			alive++
		}
	}
	return alive, p.size
}

func (p *SSHPool) markDeadAndReconnect(idx int, dead *ssh.Client) {
	if p.closed.Load() {
		return
	}
	p.mu.Lock()
	if p.clients[idx] == dead {
		p.clients[idx] = nil
		_ = dead.Close()
	}
	already := p.reconnecting[idx]
	if !already {
		p.reconnecting[idx] = true
	}
	p.mu.Unlock()

	if p.onState != nil {
		a, t := p.AliveCount()
		p.onState(a, t)
	}
	if !already {
		go p.reconnectSlot(idx)
	}
}

func (p *SSHPool) reconnectSlot(idx int) {
	p.mu.Lock()
	p.reconnecting[idx] = true
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.reconnecting[idx] = false
		p.mu.Unlock()
	}()

	backoff := 2 * time.Second
	for !p.closed.Load() {
		cli, err := p.dialOne()
		if err == nil {
			if p.closed.Load() {
				_ = cli.Close()
				return
			}
			p.mu.Lock()
			if old := p.clients[idx]; old != nil {
				_ = old.Close()
			}
			p.clients[idx] = cli
			p.mu.Unlock()
			p.onLog("%s 隧道 #%d 已连接就绪", p.label, idx+1)
			if p.onState != nil {
				a, t := p.AliveCount()
				p.onState(a, t)
			}
			return
		}
		p.onLog("%s 隧道 #%d 重连失败 (%v)，%v 后重试…", p.label, idx+1, err, backoff)
		select {
		case <-p.stopCh:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 15*time.Second {
			backoff = 15 * time.Second
		}
	}
}

func (p *SSHPool) keepAliveLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			for i := 0; i < p.size; i++ {
				p.mu.RLock()
				cli := p.clients[i]
				rec := p.reconnecting[i]
				p.mu.RUnlock()
				if cli == nil {
					if !rec {
						go p.reconnectSlot(i)
					}
					continue
				}
				done := make(chan error, 1)
				go func(c *ssh.Client) {
					_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
					done <- err
				}(cli)
				select {
				case err := <-done:
					if err != nil {
						p.onLog("检测到 %s 隧道 #%d 断开 (%v)，自动重连中…", p.label, i+1, err)
						p.markDeadAndReconnect(i, cli)
					}
				case <-time.After(8 * time.Second):
					p.onLog("%s 隧道 #%d 心跳超时，自动重连中…", p.label, i+1)
					p.markDeadAndReconnect(i, cli)
				case <-p.stopCh:
					return
				}
			}
		}
	}
}

func (p *SSHPool) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	close(p.stopCh)
	p.mu.Lock()
	for i, c := range p.clients {
		if c != nil {
			_ = c.Close()
			p.clients[i] = nil
		}
	}
	p.mu.Unlock()
}
