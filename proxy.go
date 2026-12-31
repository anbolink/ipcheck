package ipcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	socksVersion5      = 0x05
	socksAuthNone      = 0x00
	socksAuthUserPass  = 0x02
	socksAuthNoAccept  = 0xFF
	socksUserPassVer   = 0x01
	socksCmdConnect    = 0x01
	socksAtypIPv4      = 0x01
	socksAtypDomain    = 0x03
	socksAtypIPv6      = 0x04
	defaultSOCKS5Port  = "1080"
	defaultHTTPPort    = "80"
	defaultHTTPSPort   = "443"
	maxSOCKS5FieldSize = 255
)

// parseProxyURL parses standard proxy URLs (http://, https://, socks5://,
// socks5h://) and shorthand host:port or host:port:user:pass forms.
// Shorthand entries without a scheme default to socks5://.
func parseProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("proxy address must not be empty")
	}

	normalized := trimmed
	if !strings.Contains(trimmed, "://") {
		if shorthand, ok := parseShorthandProxy(trimmed); ok {
			normalized = shorthand
		} else {
			normalized = "socks5://" + trimmed
		}
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if !isSupportedScheme(u.Scheme) {
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https, socks5, or socks5h)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("proxy URL must include a host")
	}
	return u, nil
}

// parseShorthandProxy converts host:port:user:pass into a socks5:// URL.
func parseShorthandProxy(raw string) (string, bool) {
	parts := strings.SplitN(raw, ":", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	if _, err := strconv.Atoi(parts[1]); err != nil {
		return "", false
	}
	userInfo := url.UserPassword(parts[2], parts[3]).String()
	return fmt.Sprintf("socks5://%s@%s:%s", userInfo, parts[0], parts[1]), true
}

func isSupportedScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

// RedactProxyURL masks any password embedded in a proxy URL or
// host:port:user:pass shorthand as "***" so credentials are never printed.
func RedactProxyURL(raw string) string {
	u, err := parseProxyURL(raw)
	if err != nil {
		return "<invalid-proxy>"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return fmt.Sprintf("%s://%s:***@%s", u.Scheme, u.User.Username(), u.Host)
		}
	}
	return u.String()
}

func newProxyTransport(proxyURL *url.URL) *http.Transport {
	base := http.DefaultTransport.(*http.Transport).Clone()
	switch proxyURL.Scheme {
	case "http", "https":
		base.Proxy = http.ProxyURL(proxyURL)
	case "socks5", "socks5h":
		base.Proxy = nil
		base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5(ctx, proxyURL, network, addr)
		}
	}
	return base
}

func dialSOCKS5(ctx context.Context, proxyURL *url.URL, network, targetAddr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("socks5 dialer only supports tcp, got %q", network)
	}
	proxyAddr := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		proxyAddr = net.JoinHostPort(proxyAddr, defaultSOCKS5Port)
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to socks5 proxy %s: %w", proxyAddr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := watchContext(ctx, conn)
	defer stopCancel()

	if err := socks5Handshake(conn, proxyURL.User); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := socks5Connect(conn, targetAddr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func watchContext(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func socks5Handshake(conn net.Conn, userInfo *url.Userinfo) error {
	methods := []byte{socksAuthNone}
	hasAuth := userInfo != nil && userInfo.Username() != ""
	if hasAuth {
		methods = []byte{socksAuthNone, socksAuthUserPass}
	}

	greeting := append([]byte{socksVersion5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != socksVersion5 {
		return fmt.Errorf("socks5 unexpected version %d", resp[0])
	}

	switch resp[1] {
	case socksAuthNone:
		return nil
	case socksAuthUserPass:
		if !hasAuth {
			return errors.New("socks5 proxy requires username/password authentication")
		}
		return socks5AuthRFC1929(conn, userInfo)
	case socksAuthNoAccept:
		return errors.New("socks5 proxy rejected all authentication methods")
	default:
		return fmt.Errorf("socks5 unsupported auth method %d", resp[1])
	}
}

func socks5AuthRFC1929(conn net.Conn, userInfo *url.Userinfo) error {
	user := userInfo.Username()
	pass, _ := userInfo.Password()
	if len(user) > maxSOCKS5FieldSize || len(pass) > maxSOCKS5FieldSize {
		return errors.New("socks5 credentials exceed 255 bytes")
	}

	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, socksUserPassVer, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)

	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5 auth write: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 auth read: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("socks5 authentication failed")
	}
	return nil
}

func socks5Connect(conn net.Conn, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	req, err := buildSOCKS5ConnectRequest(host, uint16(port))
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}
	return readSOCKS5ConnectReply(conn)
}

func buildSOCKS5ConnectRequest(host string, port uint16) ([]byte, error) {
	req := []byte{socksVersion5, socksCmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, socksAtypIPv4)
			req = append(req, ip4...)
		} else {
			req = append(req, socksAtypIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > maxSOCKS5FieldSize {
			return nil, fmt.Errorf("socks5 target hostname exceeds %d bytes", maxSOCKS5FieldSize)
		}
		req = append(req, socksAtypDomain, byte(len(host)))
		req = append(req, host...)
	}
	return append(req, byte(port>>8), byte(port&0xff)), nil
}

func readSOCKS5ConnectReply(conn net.Conn) error {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("socks5 reply read: %w", err)
	}
	if header[0] != socksVersion5 {
		return fmt.Errorf("socks5 unexpected reply version %d", header[0])
	}
	if header[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with reply code 0x%02x", header[1])
	}

	var drainLen int
	switch header[3] {
	case socksAtypIPv4:
		drainLen = net.IPv4len + 2
	case socksAtypIPv6:
		drainLen = net.IPv6len + 2
	case socksAtypDomain:
		sizeBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, sizeBuf); err != nil {
			return fmt.Errorf("socks5 reply domain length: %w", err)
		}
		drainLen = int(sizeBuf[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown address type 0x%02x", header[3])
	}

	if _, err := io.CopyN(io.Discard, conn, int64(drainLen)); err != nil {
		return fmt.Errorf("socks5 reply drain: %w", err)
	}
	return nil
}
