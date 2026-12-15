package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type EmbeddedSocks5 struct {
	dialer      Dialer
	router      *ChinaIPRouter
	physIfIdx   uint32
	bypassChina bool
	bypassLan   bool
	requireAuth bool

	username string
	password string
	ln       net.Listener
	wg       sync.WaitGroup

	txBytes     atomic.Int64
	rxBytes     atomic.Int64
	activeConns atomic.Int64
	proxyConns  atomic.Int64
	directConns atomic.Int64
}

type TrafficStats struct {
	TxBytes     int64 `json:"txBytes"`
	RxBytes     int64 `json:"rxBytes"`
	ActiveConns int64 `json:"activeConns"`
	ProxyConns  int64 `json:"proxyConns"`
	DirectConns int64 `json:"directConns"`
}

func (s *EmbeddedSocks5) Stats() TrafficStats {
	return TrafficStats{
		TxBytes:     s.txBytes.Load(),
		RxBytes:     s.rxBytes.Load(),
		ActiveConns: s.activeConns.Load(),
		ProxyConns:  s.proxyConns.Load(),
		DirectConns: s.directConns.Load(),
	}
}

type countingWriter struct {
	w       io.Writer
	counter *atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		cw.counter.Add(int64(n))
	}
	return n, err
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func StartEmbeddedSocks5(dialer Dialer, router *ChinaIPRouter, physIfIdx uint32, bypassChina, bypassLan bool, listenPort int, requireAuth bool) (*EmbeddedSocks5, int, error) {
	listenAddr := fmt.Sprintf("127.0.0.1:%d", listenPort)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, 0, err
	}
	s := &EmbeddedSocks5{
		dialer:      dialer,
		router:      router,
		physIfIdx:   physIfIdx,
		bypassChina: bypassChina,
		bypassLan:   bypassLan,
		requireAuth: requireAuth,
		username:    randHex(16),
		password:    randHex(24),
		ln:          ln,
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return s, port, nil
}

func (s *EmbeddedSocks5) Stop() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.wg.Wait()
}

func (s *EmbeddedSocks5) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)

	// 1. SOCKS5 Greeting
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if s.requireAuth {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// 2. RFC 1929 Auth
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(br, authHdr); err != nil || authHdr[0] != 0x01 {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		uBytes := make([]byte, authHdr[1])
		if _, err := io.ReadFull(br, uBytes); err != nil {
			return
		}
		pLenByte, err := br.ReadByte()
		if err != nil {
			return
		}
		pBytes := make([]byte, pLenByte)
		if _, err := io.ReadFull(br, pBytes); err != nil {
			return
		}
		uOK := subtle.ConstantTimeCompare(uBytes, []byte(s.username)) == 1
		pOK := subtle.ConstantTimeCompare(pBytes, []byte(s.password)) == 1
		if !uOK || !pOK {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		hasNoAuth := false
		for _, m := range methods {
			if m == 0x00 {
				hasNoAuth = true
				break
			}
		}
		if !hasNoAuth {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// 3. SOCKS5 Request
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil {
		return
	}
	if reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		s.sendReply(conn, 0x07)
		return
	}

	var targetHost string
	switch reqHdr[3] {
	case 0x01:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		targetHost = net.IP(addr).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, l)
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		targetHost = string(dom)
	case 0x04:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		targetHost = net.IP(addr).String()
	default:
		s.sendReply(conn, 0x08)
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf))

	// 4. Route decision: work endpoint > direct (China/LAN) > default SSH
	direct := false
	connectHost := targetHost
	isWork := false
	if wr, ok := s.dialer.(workTargetRouter); ok {
		isWork = wr.IsWorkTarget(targetHost)
	}
	if !isWork && s.router != nil {
		direct, connectHost = s.router.ResolveRoute(targetHost, s.bypassChina, s.bypassLan)
	}

	var remote net.Conn
	var err error
	addr := net.JoinHostPort(connectHost, strconv.Itoa(targetPort))
	if direct {
		d := &net.Dialer{
			Timeout: 10 * time.Second,
			Control: bindSocketToInterface(s.physIfIdx),
		}
		remote, err = d.Dial("tcp4", addr)
	} else if s.dialer != nil {
		remote, err = s.dialer.Dial("tcp", addr)
	} else {
		err = fmt.Errorf("SSH 隧道尚未就绪")
	}
	if err != nil {
		s.sendReply(conn, 0x05)
		return
	}
	defer remote.Close()

	_ = conn.SetDeadline(time.Time{})
	s.sendReply(conn, 0x00)

	// 5. Bidirectional Relay with atomic traffic accounting
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)
	if direct {
		s.directConns.Add(1)
	} else {
		s.proxyConns.Add(1)
	}

	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		_, _ = io.Copy(&countingWriter{w: remote, counter: &s.txBytes}, br)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(&countingWriter{w: conn, counter: &s.rxBytes}, remote)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	relayWG.Wait()
}

func (s *EmbeddedSocks5) sendReply(conn net.Conn, rep byte) {
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

type EmbeddedHTTPProxy struct {
	socks *EmbeddedSocks5
	ln    net.Listener
	wg    sync.WaitGroup
}

func StartEmbeddedHTTPProxy(socks *EmbeddedSocks5, listenPort int) (*EmbeddedHTTPProxy, int, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	if err != nil {
		return nil, 0, err
	}
	h := &EmbeddedHTTPProxy{socks: socks, ln: ln}
	port := ln.Addr().(*net.TCPAddr).Port
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.handleConn(conn)
		}
	}()
	return h, port, nil
}

func (h *EmbeddedHTTPProxy) Stop() {
	if h.ln != nil {
		_ = h.ln.Close()
	}
	h.wg.Wait()
}

func (h *EmbeddedHTTPProxy) dialTarget(targetHost, targetPort string) (net.Conn, bool, error) {
	direct := false
	connectHost := targetHost
	isWork := false
	if wr, ok := h.socks.dialer.(workTargetRouter); ok {
		isWork = wr.IsWorkTarget(targetHost)
	}
	if !isWork && h.socks.router != nil {
		direct, connectHost = h.socks.router.ResolveRoute(targetHost, h.socks.bypassChina, h.socks.bypassLan)
	}
	addr := net.JoinHostPort(connectHost, targetPort)
	if direct {
		d := &net.Dialer{
			Timeout: 10 * time.Second,
			Control: bindSocketToInterface(h.socks.physIfIdx),
		}
		c, err := d.Dial("tcp4", addr)
		return c, true, err
	}
	if h.socks.dialer == nil {
		return nil, false, fmt.Errorf("SSH 隧道尚未就绪")
	}
	c, err := h.socks.dialer.Dial("tcp", addr)
	return c, false, err
}

func (h *EmbeddedHTTPProxy) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		host, port, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			port = "443"
		}
		remote, direct, err := h.dialTarget(host, port)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer remote.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

		h.socks.activeConns.Add(1)
		defer h.socks.activeConns.Add(-1)
		if direct {
			h.socks.directConns.Add(1)
		} else {
			h.socks.proxyConns.Add(1)
		}

		var relayWG sync.WaitGroup
		relayWG.Add(1)
		go func() {
			defer relayWG.Done()
			_, _ = io.Copy(&countingWriter{w: remote, counter: &h.socks.txBytes}, br)
			if cw, ok := remote.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		_, _ = io.Copy(&countingWriter{w: conn, counter: &h.socks.rxBytes}, remote)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		relayWG.Wait()
		return
	}

	// Plain HTTP proxy request
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	hName, hPort, err := net.SplitHostPort(host)
	if err != nil {
		hName = host
		hPort = "80"
	}
	remote, direct, err := h.dialTarget(hName, hPort)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer remote.Close()

	h.socks.activeConns.Add(1)
	defer h.socks.activeConns.Add(-1)
	if direct {
		h.socks.directConns.Add(1)
	} else {
		h.socks.proxyConns.Add(1)
	}

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	if err := req.Write(&countingWriter{w: remote, counter: &h.socks.txBytes}); err != nil {
		return
	}
	if isUpgradeRequest(req) {
		h.relayUpgrade(conn, br, remote)
		return
	}
	// This handler serves one request per client connection, so the response
	// must tell the browser not to reuse it. With a keep-alive upstream, the
	// previous io.Copy blocked until the server closed, and the browser's next
	// request sat unread behind it until the proxy timeout (tens of seconds).
	resp, err := http.ReadResponse(bufio.NewReader(remote), req)
	if err != nil {
		return
	}
	resp.Close = true
	if resp.ProtoAtLeast(1, 1) {
		resp.Header.Set("Connection", "close")
	}
	_ = resp.Write(&countingWriter{w: conn, counter: &h.socks.rxBytes})
}

// isUpgradeRequest reports whether the request asks to switch protocols
// (WebSocket, or any other Upgrade handshake).
func isUpgradeRequest(req *http.Request) bool {
	if req.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range req.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// relayUpgrade forwards the upstream's response headers and, after a 101
// Switching Protocols, relays bytes in both directions until either side
// closes. A WebSocket cannot use the one-request-per-connection path: after
// the handshake the same TCP streams stay open for the tunnel's lifetime.
func (h *EmbeddedHTTPProxy) relayUpgrade(conn net.Conn, client *bufio.Reader, remote net.Conn) {
	rbr := bufio.NewReader(remote)
	var head strings.Builder
	statusCode := 0
	for {
		line, err := rbr.ReadString('\n')
		if err != nil {
			return
		}
		head.WriteString(line)
		if statusCode == 0 {
			if fields := strings.Fields(line); len(fields) >= 2 {
				statusCode, _ = strconv.Atoi(fields[1])
			}
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	out := &countingWriter{w: conn, counter: &h.socks.rxBytes}
	if _, err := io.WriteString(out, head.String()); err != nil {
		return
	}
	if statusCode != http.StatusSwitchingProtocols {
		// The upgrade was refused (401/400/...): deliver the rest and close.
		_, _ = io.Copy(out, rbr)
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&countingWriter{w: remote, counter: &h.socks.txBytes}, client)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(out, rbr)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	wg.Wait()
}

func buildTunnelYaml(tunName, tunIP string, socksPort int, user, pass string) string {
	return fmt.Sprintf(`tunnel:
  name: %s
  mtu: 8500
  ipv4: %s
  ipv6: 'fc00::1'

socks5:
  port: %d
  address: 127.0.0.1
  udp: 'tcp'
  username: '%s'
  password: '%s'

misc:
  task-stack-size: 81920
  connect-timeout: 10000
  read-write-timeout: 60000
  log-level: warn
`, tunName, tunIP, socksPort, user, pass)
}
