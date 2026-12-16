package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/living-metal/bronze/internal/config"
)

func startFakeRESPServer(t *testing.T, expectedAuth []string, pongReply string) string {
	t.Helper()

	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleFakeRESPConn(conn, expectedAuth, pongReply)
		}
	}()

	return ln.Addr().String()
}

func startRawTCPServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()

	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func startFakeTLSRESPServer(t *testing.T, pongReply string) (string, *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	lc := &net.ListenConfig{}
	rawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ln := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	t.Cleanup(func() {
		_ = ln.Close()
	})

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleFakeRESPConn(conn, nil, pongReply)
		}
	}()

	return ln.Addr().String(), pool
}

func handleFakeRESPConn(conn net.Conn, expectedAuth []string, pongReply string) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)

	authed := len(expectedAuth) == 0
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			if len(args)-1 == len(expectedAuth) {
				match := true
				for i := range expectedAuth {
					if args[i+1] != expectedAuth[i] {
						match = false
						break
					}
				}
				if match {
					authed = true
					if _, writeErr := io.WriteString(conn, "+OK\r\n"); writeErr != nil {
						return
					}
					continue
				}
			}
			if _, writeErr := io.WriteString(conn, "-WRONGPASS invalid credentials\r\n"); writeErr != nil {
				return
			}
			return
		case "PING":
			if !authed {
				if _, writeErr := io.WriteString(conn, "-NOAUTH Authentication required\r\n"); writeErr != nil {
					return
				}
				return
			}
			if _, writeErr := io.WriteString(conn, pongReply); writeErr != nil {
				return
			}
		default:
			if _, writeErr := io.WriteString(conn, "-ERR unknown command\r\n"); writeErr != nil {
				return
			}
		}
	}
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	header, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	header = strings.TrimRight(header, "\r\n")
	if !strings.HasPrefix(header, "*") {
		return nil, errors.New("expected array")
	}
	count, err := strconv.Atoi(header[1:])
	if err != nil || count < 0 {
		return nil, errors.New("invalid array count")
	}
	out := make([]string, 0, count)
	for range count {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimRight(lenLine, "\r\n")
		if !strings.HasPrefix(lenLine, "$") {
			return nil, errors.New("expected bulk string")
		}
		n, err := strconv.Atoi(lenLine[1:])
		if err != nil || n < 0 {
			return nil, errors.New("invalid bulk length")
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:n]))
	}
	return out, nil
}

func TestRedisCheckerSuccessAndAuth(t *testing.T) {
	t.Parallel()

	// 1. Unauthenticated Valkey/Redis PING -> +PONG.
	addrNoAuth := startFakeRESPServer(t, nil, "+PONG\r\n")
	checker, err := NewRedisChecker(config.Secret("redis://"+addrNoAuth), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker() error = %v", err)
	}
	if readyErr := checker.Ready(t.Context()); readyErr != nil {
		t.Fatalf("Ready(no auth) error = %v", readyErr)
	}

	// 2. Password-only AUTH + PING -> +PONG.
	addrPass := startFakeRESPServer(t, []string{"synthetic_pw_only"}, "+PONG\r\n")
	checkerPass, err := NewRedisChecker(config.Secret("redis://:synthetic_pw_only@"+addrPass), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(pass) error = %v", err)
	}
	if readyErr := checkerPass.Ready(t.Context()); readyErr != nil {
		t.Fatalf("Ready(pass auth) error = %v", readyErr)
	}

	// 3. ACL username + password AUTH + PING -> +PONG.
	addrACL := startFakeRESPServer(t, []string{"bronze_user", "synthetic_acl_pw"}, "+PONG\r\n")
	checkerACL, err := NewRedisChecker(config.Secret("redis://bronze_user:synthetic_acl_pw@"+addrACL), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(acl) error = %v", err)
	}
	if readyErr := checkerACL.Ready(t.Context()); readyErr != nil {
		t.Fatalf("Ready(acl auth) error = %v", readyErr)
	}

	// 4. rediss:// TLS 1.2+ PING -> +PONG.
	addrTLS, rootPool := startFakeTLSRESPServer(t, "+PONG\r\n")
	checkerTLS, err := NewRedisChecker(config.Secret("rediss://"+addrTLS), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(tls) error = %v", err)
	}
	checkerTLS.tlsConfig = &tls.Config{
		RootCAs:    rootPool,
		MinVersion: tls.VersionTLS12,
	}
	if readyErr := checkerTLS.Ready(t.Context()); readyErr != nil {
		t.Fatalf("Ready(rediss TLS) error = %v", readyErr)
	}
}

func TestRedisCheckerErrorsAndHardening(t *testing.T) {
	t.Parallel()

	// 1. Nil receiver fails closed without panic.
	var nilChecker *RedisChecker
	if err := nilChecker.Ready(t.Context()); err == nil {
		t.Fatal("expected error for nil RedisChecker")
	}

	// 2. Wrong password must fail without leaking password.
	const secretPW = "synthetic_secret_pw_must_not_leak"
	addrPass := startFakeRESPServer(t, []string{"expected_pw"}, "+PONG\r\n")
	checkerBadPW, err := NewRedisChecker(config.Secret("redis://:"+secretPW+"@"+addrPass), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker() error = %v", err)
	}
	if readyErr := checkerBadPW.Ready(t.Context()); readyErr == nil {
		t.Fatal("expected error for invalid AUTH password")
	} else if strings.Contains(readyErr.Error(), secretPW) {
		t.Fatalf("Ready error leaked password: %q", readyErr.Error())
	}

	// 3. Non-PONG, prefix-spoofed, and bare-LF replies must fail.
	for _, badReply := range []string{
		"-LOADING Redis is loading\r\n",
		"+PONG_EXTRA\r\n",
		"+PONG\n",
	} {
		addrBad := startFakeRESPServer(t, nil, badReply)
		checkerBad, cErr := NewRedisChecker(config.Secret("redis://"+addrBad), time.Second)
		if cErr != nil {
			t.Fatalf("NewRedisChecker() error = %v", cErr)
		}
		if readyErr := checkerBad.Ready(t.Context()); readyErr == nil {
			t.Fatalf("expected error for invalid PING reply %q", badReply)
		}
	}

	// 4. Oversized / unterminated RESP reply is capped by maxRESPReplyBytes.
	addrFlood := startRawTCPServer(t, func(conn net.Conn) {
		payload := strings.Repeat("A", maxRESPReplyBytes*4)
		if _, writeErr := io.WriteString(conn, payload); writeErr != nil {
			return
		}
	})
	checkerFlood, err := NewRedisChecker(config.Secret("redis://"+addrFlood), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(flood) error = %v", err)
	}
	if readyErr := checkerFlood.Ready(t.Context()); readyErr == nil {
		t.Fatal("expected error for oversized unterminated RESP line")
	}

	// 5. Early caller context cancellation aborts a stalled read immediately.
	releaseStall := make(chan struct{})
	t.Cleanup(func() { close(releaseStall) })
	addrStall := startRawTCPServer(t, func(_ net.Conn) {
		<-releaseStall
	})
	checkerStall, err := NewRedisChecker(config.Secret("redis://"+addrStall), 5*time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(stall) error = %v", err)
	}
	cancelCtx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	if readyErr := checkerStall.Ready(cancelCtx); readyErr == nil {
		t.Fatal("expected error when caller cancels stalled Redis probe")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stalled Redis probe took %v after context cancel, want < 1s", elapsed)
	}

	// 6. Malformed URL with embedded password never leaks password.
	if _, parseErr := ParseRedisURL(config.Secret(fmt.Sprintf("redis://:%s%%ZZ@127.0.0.1:6379", secretPW))); parseErr == nil {
		t.Fatal("expected error for malformed URL")
	} else if strings.Contains(parseErr.Error(), secretPW) {
		t.Fatalf("ParseRedisURL error leaked password: %q", parseErr.Error())
	}

	// 7. Unsupported scheme fails; IPv6 host parses cleanly.
	if _, parseErr := ParseRedisURL(config.Secret("http://127.0.0.1:6379")); parseErr == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	ipv6Cfg, err := ParseRedisURL(config.Secret("rediss://[::1]:6380"))
	if err != nil {
		t.Fatalf("ParseRedisURL(ipv6) error = %v", err)
	}
	if ipv6Cfg.Addr != "[::1]:6380" || ipv6Cfg.HostName != "::1" || !ipv6Cfg.UseTLS {
		t.Fatalf("unexpected ipv6 RedisConfig = %+v", ipv6Cfg)
	}
}

func TestCompositeChecker(t *testing.T) {
	t.Parallel()

	empty := NewCompositeChecker(time.Second)
	if err := empty.Ready(t.Context()); err == nil {
		t.Fatal("expected empty CompositeChecker to fail closed")
	}

	// Caller slice mutations must not affect CompositeChecker.
	checks := []NamedCheck{
		{Name: "postgres", Check: func(_ context.Context) error { return nil }},
		{Name: "redis", Check: func(_ context.Context) error { return nil }},
	}
	okChecker := NewCompositeChecker(time.Second, checks...)
	checks[0].Check = func(_ context.Context) error { return errors.New("mutated") }
	if err := okChecker.Ready(t.Context()); err != nil {
		t.Fatalf("okChecker.Ready() error = %v", err)
	}

	failChecker := NewCompositeChecker(time.Second,
		NamedCheck{Name: "postgres", Check: func(_ context.Context) error { return nil }},
		NamedCheck{Name: "redis", Check: func(_ context.Context) error { return errors.New("down") }},
	)
	if err := failChecker.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "redis") {
		t.Fatalf("failChecker.Ready() = %v, want redis error", err)
	}

	// Shared overall timeout budget caps cumulative check runtime.
	sleepCheck := func(d time.Duration) func(context.Context) error {
		return func(ctx context.Context) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	budgetChecker := NewCompositeChecker(120*time.Millisecond,
		NamedCheck{Name: "first", Check: sleepCheck(80 * time.Millisecond)},
		NamedCheck{Name: "second", Check: sleepCheck(80 * time.Millisecond)},
	)
	if err := budgetChecker.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "second") {
		t.Fatalf("budgetChecker.Ready() = %v, want second check to exceed shared budget", err)
	}
}
