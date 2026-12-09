package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edward-sf/baas.to/internal/config"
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
	addrACL := startFakeRESPServer(t, []string{"baas_user", "synthetic_acl_pw"}, "+PONG\r\n")
	checkerACL, err := NewRedisChecker(config.Secret("redis://baas_user:synthetic_acl_pw@"+addrACL), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker(acl) error = %v", err)
	}
	if readyErr := checkerACL.Ready(t.Context()); readyErr != nil {
		t.Fatalf("Ready(acl auth) error = %v", readyErr)
	}
}

func TestRedisCheckerErrorsAndNoPasswordLeak(t *testing.T) {
	t.Parallel()

	// Wrong password must fail without leaking password.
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

	// Non-PONG reply fails.
	addrErr := startFakeRESPServer(t, nil, "-LOADING Redis is loading\r\n")
	checkerErr, err := NewRedisChecker(config.Secret("redis://"+addrErr), time.Second)
	if err != nil {
		t.Fatalf("NewRedisChecker() error = %v", err)
	}
	if readyErr := checkerErr.Ready(t.Context()); readyErr == nil {
		t.Fatal("expected error for non-PONG reply")
	}

	// Malformed URL with embedded password never leaks password.
	if _, parseErr := ParseRedisURL(config.Secret(fmt.Sprintf("redis://:%s%%ZZ@127.0.0.1:6379", secretPW))); parseErr == nil {
		t.Fatal("expected error for malformed URL")
	} else if strings.Contains(parseErr.Error(), secretPW) {
		t.Fatalf("ParseRedisURL error leaked password: %q", parseErr.Error())
	}

	// Unsupported scheme fails.
	if _, parseErr := ParseRedisURL(config.Secret("http://127.0.0.1:6379")); parseErr == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestCompositeChecker(t *testing.T) {
	t.Parallel()

	empty := NewCompositeChecker(time.Second)
	if err := empty.Ready(t.Context()); err == nil {
		t.Fatal("expected empty CompositeChecker to fail closed")
	}

	okChecker := NewCompositeChecker(time.Second,
		NamedCheck{Name: "postgres", Check: func(_ context.Context) error { return nil }},
		NamedCheck{Name: "redis", Check: func(_ context.Context) error { return nil }},
	)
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
}
