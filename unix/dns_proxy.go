package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type dnsCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

// LocalDNSProxy listens on 198.18.0.1:53 (UDP + TCP) and resolves queries to real public IPv4s:
//   - Overseas / force-proxy domains (or global mode): DNS-over-TCP via SSH to dnsServer:dnsPort (e.g. 8.8.8.8:53).
//   - Domestic domains (when bypassChina is enabled): UDP via physical NIC to 223.5.5.5:53, verified against China IPv4 table.
//   - AAAA queries: return clean NOERROR empty answer so clients stay on the IPv4 SSH tunnel without IPv6 stalls.
type LocalDNSProxy struct {
	dialer      Dialer
	router      *ChinaIPRouter
	physIfIdx   uint32
	bypassChina bool
	dnsServer   string
	dnsPort     int

	udpConn *net.UDPConn
	tcpLn   net.Listener
	mu      sync.RWMutex
	cache   map[string]dnsCacheEntry
	closed  chan struct{}
}

func StartLocalDNSProxy(listenIP string, dialer Dialer, router *ChinaIPRouter, physIfIdx uint32, bypassChina bool, dnsServer string, dnsPort int) (*LocalDNSProxy, error) {
	if strings.TrimSpace(dnsServer) == "" {
		dnsServer = "8.8.8.8"
	}
	if dnsPort <= 0 || dnsPort > 65535 {
		dnsPort = 53
	}

	udpAddr := &net.UDPAddr{IP: net.ParseIP(listenIP), Port: 53}
	var udpConn *net.UDPConn
	var err error
	// Retry briefly while Windows finishes bringing up 198.18.0.1 on SshVpnTun
	for i := 0; i < 15; i++ {
		udpConn, err = net.ListenUDP("udp4", udpAddr)
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("监听本地 DNS %s:53 失败: %w", listenIP, err)
	}

	tcpLn, _ := net.Listen("tcp4", net.JoinHostPort(listenIP, "53"))

	p := &LocalDNSProxy{
		dialer:      dialer,
		router:      router,
		physIfIdx:   physIfIdx,
		bypassChina: bypassChina,
		dnsServer:   strings.TrimSpace(dnsServer),
		dnsPort:     dnsPort,
		udpConn:     udpConn,
		tcpLn:       tcpLn,
		cache:       make(map[string]dnsCacheEntry, 512),
		closed:      make(chan struct{}),
	}

	go p.serveUDP()
	if tcpLn != nil {
		go p.serveTCP()
	}
	return p, nil
}

func (p *LocalDNSProxy) Stop() {
	select {
	case <-p.closed:
		return
	default:
		close(p.closed)
	}
	if p.udpConn != nil {
		_ = p.udpConn.Close()
	}
	if p.tcpLn != nil {
		_ = p.tcpLn.Close()
	}
}

func (p *LocalDNSProxy) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := p.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		go func(q []byte, client *net.UDPAddr) {
			resp := p.handleQuery(q)
			if len(resp) > 0 {
				_, _ = p.udpConn.WriteToUDP(resp, client)
			}
		}(req, addr)
	}
}

func (p *LocalDNSProxy) serveTCP() {
	for {
		conn, err := p.tcpLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			lenBuf := make([]byte, 2)
			if _, err := io.ReadFull(c, lenBuf); err != nil {
				return
			}
			qLen := int(binary.BigEndian.Uint16(lenBuf))
			if qLen < 12 || qLen > 4096 {
				return
			}
			q := make([]byte, qLen)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			resp := p.handleQuery(q)
			if len(resp) > 0 {
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}
		}(conn)
	}
}

func (p *LocalDNSProxy) handleQuery(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	qname, qtype, ok := parseDNSQuestion(q)
	if !ok {
		resp, _ := p.queryUpstreamTCP(q)
		return resp
	}

	// Return empty NOERROR for AAAA (28) & HTTPS/SVCB (65) to keep apps on clean IPv4 TCP
	if qtype == 28 {
		return buildEmptyNoError(q)
	}

	cacheKey := fmt.Sprintf("%s:%d", qname, qtype)
	now := time.Now()
	p.mu.RLock()
	if entry, found := p.cache[cacheKey]; found && entry.expiresAt.After(now) {
		cached := make([]byte, len(entry.resp))
		copy(cached, entry.resp)
		p.mu.RUnlock()
		cached[0], cached[1] = q[0], q[1]
		return cached
	}
	p.mu.RUnlock()

	var resp []byte
	var cnFallback []byte
	var err error

	if p.bypassChina && qtype == 1 && !isForceProxyDomain(qname) && p.router != nil {
		// Try domestic DNS first; accept immediately ONLY if it returns a genuine public China IPv4
		if cnResp, cnErr := p.queryDomesticUDP(q); cnErr == nil && len(cnResp) >= 12 {
			cnFallback = cnResp
			if hasPublicChinaIPv4Answer(cnResp, p.router) {
				resp = cnResp
			}
		}
	}

	if len(resp) == 0 {
		resp, err = p.queryUpstreamTCP(q)
		if err != nil || len(resp) < 12 {
			// When main SSH is temporarily down, fall back to domestic/local UDP DNS
			// without caching so work/internal domains keep resolving and overseas
			// domains recover immediately once main SSH reconnects.
			if len(cnFallback) >= 12 {
				return cnFallback
			}
			if !isForceProxyDomain(qname) {
				if fb, fbErr := p.queryDomesticUDP(q); fbErr == nil && len(fb) >= 12 {
					return fb
				}
			}
			return buildServFail(q)
		}
	}

	p.mu.Lock()
	if len(p.cache) > 2000 {
		p.cache = make(map[string]dnsCacheEntry, 512)
	}
	copied := make([]byte, len(resp))
	copy(copied, resp)
	p.cache[cacheKey] = dnsCacheEntry{resp: copied, expiresAt: now.Add(2 * time.Minute)}
	p.mu.Unlock()
	return resp
}

func (p *LocalDNSProxy) queryUpstreamTCP(q []byte) ([]byte, error) {
	addr := net.JoinHostPort(p.dnsServer, strconv.Itoa(p.dnsPort))
	conn, err := p.dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf))
	if rLen < 12 || rLen > 16384 {
		return nil, fmt.Errorf("invalid dns tcp response length %d", rLen)
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (p *LocalDNSProxy) queryDomesticUDP(q []byte) ([]byte, error) {
	d := &net.Dialer{
		Timeout: 600 * time.Millisecond,
		Control: bindSocketToInterface(p.physIfIdx),
	}
	conn, err := d.Dial("udp4", "223.5.5.5:53")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(600 * time.Millisecond))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func parseDNSQuestion(msg []byte) (string, uint16, bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 || off+1+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(msg[off+1:off+1+l])))
		off += 1 + l
	}
	if off+4 > len(msg) {
		return "", 0, false
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	return strings.Join(labels, "."), qtype, true
}

func hasPublicChinaIPv4Answer(msg []byte, router *ChinaIPRouter) bool {
	if len(msg) < 12 {
		return false
	}
	// Check RCODE == 0 (NOERROR)
	if msg[3]&0x0F != 0 {
		return false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return false
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return false
		}
		off = next + 4
	}
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			return false
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(msg) {
			return false
		}
		if rtype == 1 && rdlen == 4 {
			ipVal := binary.BigEndian.Uint32(msg[rdataOff : rdataOff+4])
			if !isPrivateIPv4(ipVal) && router.IsChinaIPv4(ipVal) {
				return true
			}
		}
		off = rdataOff + rdlen
	}
	return false
}

func skipDNSName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		off += 1 + l
	}
	return 0, false
}

func buildEmptyNoError(q []byte) []byte {
	// Keep header + question section, set QR=1, RA=1, RCODE=0, AN/NS/AR=0
	end := 12
	if qd := binary.BigEndian.Uint16(q[4:6]); qd > 0 {
		if next, ok := skipDNSName(q, 12); ok && next+4 <= len(q) {
			end = next + 4
		}
	}
	resp := make([]byte, end)
	copy(resp, q[:end])
	resp[2] = (q[2] & 0x01) | 0x80 // QR=1, preserve RD
	resp[3] = 0x80                 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func buildServFail(q []byte) []byte {
	resp := buildEmptyNoError(q)
	resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
	return resp
}
