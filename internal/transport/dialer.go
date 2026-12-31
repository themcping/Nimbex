package transport

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// DialOptions controls Google Edge IP pinning and TLS ClientHello fragmentation.
type DialOptions struct {
	EdgeIP          string
	TLSFragment     bool
	FragmentBytes   int
	FragmentDelayMs int
	DialTimeout     time.Duration
}

// NewDialContext returns a DialContext function that optionally pins Google
// hosts (script.google.com & script.googleusercontent.com) to a chosen clean
// Google Edge IP and fragments the initial TLS ClientHello packet.
func NewDialContext(opts DialOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	baseDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		targetAddr := addr
		host, port, err := net.SplitHostPort(addr)
		if err == nil && opts.EdgeIP != "" && isGoogleHost(host) {
			targetAddr = net.JoinHostPort(opts.EdgeIP, port)
		}

		conn, err := baseDialer.DialContext(ctx, network, targetAddr)
		if err != nil {
			return nil, err
		}

		if opts.TLSFragment {
			chunkSize := opts.FragmentBytes
			if chunkSize <= 0 {
				chunkSize = 40
			}
			delay := time.Duration(opts.FragmentDelayMs) * time.Millisecond
			return &fragmentConn{
				Conn:      conn,
				chunkSize: chunkSize,
				delay:     delay,
			}, nil
		}

		return conn, nil
	}
}

func isGoogleHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "script.google.com" ||
		strings.HasSuffix(h, ".google.com") ||
		strings.HasSuffix(h, ".googleusercontent.com") ||
		strings.HasSuffix(h, ".googleapis.com")
}

// fragmentConn splits the very first Write (TLS ClientHello) into small TCP
// chunks with an optional delay to bypass naive SNI DPI inspection.
type fragmentConn struct {
	net.Conn
	mu        sync.Mutex
	done      bool
	chunkSize int
	delay     time.Duration
}

func (f *fragmentConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	alreadyDone := f.done
	if !alreadyDone {
		f.done = true
	}
	f.mu.Unlock()

	if alreadyDone || len(p) <= f.chunkSize {
		return f.Conn.Write(p)
	}

	total := 0
	for total < len(p) {
		end := total + f.chunkSize
		if end > len(p) {
			end = len(p)
		}
		n, err := f.Conn.Write(p[total:end])
		total += n
		if err != nil {
			return total, err
		}
		if total < len(p) && f.delay > 0 {
			time.Sleep(f.delay)
		}
	}
	return total, nil
}
