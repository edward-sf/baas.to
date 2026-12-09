// Package probe implements dependency readiness checks (PostgreSQL, optional Valkey/Redis).
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/edward-sf/baas.to/internal/config"
)

const defaultRedisProbeTimeout = 3 * time.Second

// RedisConfig holds parsed connection parameters for a RESP PING probe.
type RedisConfig struct {
	Addr     string
	Username string
	Password config.Secret
	UseTLS   bool
	HostName string
}

// ParseRedisURL parses a redis:// or rediss:// URL without ever echoing raw credentials on error.
func ParseRedisURL(rawURL config.Secret) (RedisConfig, error) {
	if rawURL.IsEmpty() {
		return RedisConfig{}, errors.New("redis URL must not be empty")
	}

	u, err := url.Parse(rawURL.Value())
	if err != nil {
		return RedisConfig{}, errors.New("parse redis URL: invalid connection string")
	}

	var useTLS bool
	switch strings.ToLower(u.Scheme) {
	case "redis":
		useTLS = false
	case "rediss":
		useTLS = true
	default:
		return RedisConfig{}, fmt.Errorf("unsupported redis scheme %q: must be redis or rediss", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return RedisConfig{}, errors.New("redis URL missing host")
	}
	port := u.Port()
	if port == "" {
		port = "6379"
	}

	var username string
	var password config.Secret
	if u.User != nil {
		username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			password = config.Secret(pw)
		}
	}

	return RedisConfig{
		Addr:     net.JoinHostPort(host, port),
		Username: username,
		Password: password,
		UseTLS:   useTLS,
		HostName: host,
	}, nil
}

// RedisChecker performs a lightweight RESP AUTH (if configured) + PING check
// against an optional Valkey / Redis instance with zero external client dependencies.
type RedisChecker struct {
	cfg     RedisConfig
	timeout time.Duration
}

// NewRedisChecker constructs a RedisChecker from a redis:// or rediss:// URL.
func NewRedisChecker(rawURL config.Secret, timeout time.Duration) (*RedisChecker, error) {
	cfg, err := ParseRedisURL(rawURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultRedisProbeTimeout
	}
	return &RedisChecker{
		cfg:     cfg,
		timeout: timeout,
	}, nil
}

// Ready verifies that the Valkey / Redis endpoint accepts connections and replies +PONG.
func (c *RedisChecker) Ready(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: c.timeout}
	var (
		conn net.Conn
		err  error
	)
	if c.cfg.UseTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: c.cfg.HostName,
				MinVersion: tls.VersionTLS12,
			},
		}
		conn, err = tlsDialer.DialContext(probeCtx, "tcp", c.cfg.Addr)
	} else {
		conn, err = dialer.DialContext(probeCtx, "tcp", c.cfg.Addr)
	}
	if err != nil {
		return errors.New("redis readiness dial failed")
	}
	defer func() {
		_ = conn.Close()
	}()

	if deadline, ok := probeCtx.Deadline(); ok {
		if dlErr := conn.SetDeadline(deadline); dlErr != nil {
			return fmt.Errorf("set redis probe deadline: %w", dlErr)
		}
	}

	reader := bufio.NewReaderSize(conn, 256)

	if !c.cfg.Password.IsEmpty() {
		var authCmd string
		if c.cfg.Username != "" {
			authCmd = encodeRESPCommand("AUTH", c.cfg.Username, c.cfg.Password.Value())
		} else {
			authCmd = encodeRESPCommand("AUTH", c.cfg.Password.Value())
		}
		if _, writeErr := io.WriteString(conn, authCmd); writeErr != nil {
			return errors.New("redis readiness AUTH write failed")
		}
		line, readErr := readRESPLine(reader)
		if readErr != nil || !strings.HasPrefix(line, "+OK") {
			return errors.New("redis readiness AUTH failed")
		}
	}

	if _, writeErr := io.WriteString(conn, encodeRESPCommand("PING")); writeErr != nil {
		return errors.New("redis readiness PING write failed")
	}
	line, readErr := readRESPLine(reader)
	if readErr != nil || !strings.HasPrefix(line, "+PONG") {
		return errors.New("redis readiness PING failed")
	}

	return nil
}

func encodeRESPCommand(args ...string) string {
	var b strings.Builder
	b.WriteByte('*')
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString("\r\n")
	for _, arg := range args {
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(len(arg)))
		b.WriteString("\r\n")
		b.WriteString(arg)
		b.WriteString("\r\n")
	}
	return b.String()
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
