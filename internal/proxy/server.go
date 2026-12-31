package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nimbex/nimbex/internal/protocol"
	"github.com/nimbex/nimbex/internal/transport"
)

// Server exposes a local HTTP/HTTPS proxy, SOCKS5 proxy, and a zero-CA
// /proxy?url= gateway backed by the encrypted Google Apps Script transport.
type Server struct {
	client    *transport.Client
	ca        *LocalCA
	mitmHTTPS bool
	maxBody   int64
	verbose   bool

	reqCount uint64
	errCount uint64
	bytesIn  uint64
	bytesOut uint64
}

// NewServer creates a local Nimbex proxy server.
func NewServer(client *transport.Client, ca *LocalCA, mitmHTTPS bool, maxBodyMB int, verbose bool) *Server {
	if maxBodyMB <= 0 {
		maxBodyMB = 20
	}
	return &Server{
		client:    client,
		ca:        ca,
		mitmHTTPS: mitmHTTPS,
		maxBody:   int64(maxBodyMB) * 1024 * 1024,
		verbose:   verbose,
	}
}

// ServeHTTP dispatches CONNECT tunnels, standard HTTP proxy requests, and
// local /proxy?url=... + /healthz gateway requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}

	// Local zero-CA gateway endpoints (when called directly, not as a proxy)
	if !r.URL.IsAbs() {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"ok":true,"requests":%d,"errors":%d,"bytes_in":%d,"bytes_out":%d}`,
				atomic.LoadUint64(&s.reqCount),
				atomic.LoadUint64(&s.errCount),
				atomic.LoadUint64(&s.bytesIn),
				atomic.LoadUint64(&s.bytesOut),
			)
			return
		case "/proxy":
			target := strings.TrimSpace(r.URL.Query().Get("url"))
			if target == "" {
				http.Error(w, "usage: /proxy?url=https://example.com", http.StatusBadRequest)
				return
			}
			s.forwardRequest(w, r, target)
			return
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintln(w, "Nimbex Serverless Apps Script Proxy")
			fmt.Fprintln(w, "Usage:")
			fmt.Fprintln(w, "  - Configure HTTP/HTTPS proxy to this address")
			fmt.Fprintln(w, "  - Or use the SOCKS5 listener (default 127.0.0.1:1080)")
			fmt.Fprintln(w, "  - Or fetch directly: /proxy?url=https://api.ipify.org")
			fmt.Fprintln(w, "  - Health & stats:    /healthz")
			return
		}
	}

	s.forwardRequest(w, r, r.URL.String())
}

func (s *Server) forwardRequest(w http.ResponseWriter, r *http.Request, targetURL string) {
	start := time.Now()
	atomic.AddUint64(&s.reqCount, 1)

	var bodyB64 string
	if r.Body != nil {
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, s.maxBody))
		if err != nil {
			atomic.AddUint64(&s.errCount, 1)
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		atomic.AddUint64(&s.bytesOut, uint64(len(bodyBytes)))
		if len(bodyBytes) > 0 {
			bodyB64 = base64.StdEncoding.EncodeToString(bodyBytes)
		}
	}

	relayReq := &protocol.RelayRequest{
		Action:  "fetch",
		Method:  r.Method,
		URL:     targetURL,
		Headers: protocol.FilterHeaders(r.Header),
		BodyB64: bodyB64,
		TS:      time.Now().Unix(),
	}

	relayResp, err := s.client.Do(r.Context(), relayReq)
	if err != nil {
		atomic.AddUint64(&s.errCount, 1)
		log.Printf("[ERR] %s %s -> %v", r.Method, targetURL, err)
		http.Error(w, "nimbex relay error: "+err.Error(), http.StatusBadGateway)
		return
	}

	respBody, err := base64.StdEncoding.DecodeString(relayResp.BodyB64)
	if err != nil {
		atomic.AddUint64(&s.errCount, 1)
		http.Error(w, "invalid relay body encoding", http.StatusBadGateway)
		return
	}
	atomic.AddUint64(&s.bytesIn, uint64(len(respBody)))

	protocol.CopyResponseHeaders(w.Header(), relayResp.Headers)
	status := relayResp.Status
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if status != http.StatusNoContent && status != http.StatusNotModified && r.Method != http.MethodHead {
		_, _ = w.Write(respBody)
	}

	if s.verbose {
		log.Printf("[%d] %s %s (%d B, %s)", status, r.Method, targetURL, len(respBody), time.Since(start).Round(time.Millisecond))
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !s.mitmHTTPS || s.ca == nil {
		http.Error(w, "HTTPS CONNECT requires --mitm (Apps Script UrlFetchApp cannot tunnel raw TLS sockets); use `nimbex fetch` or `/proxy?url=...` without CA", http.StatusNotImplemented)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		return
	}

	host := r.Host
	cert, err := s.ca.CertForHost(host)
	if err != nil {
		log.Printf("[ERR] sign cert for %s: %v", host, err)
		clientConn.Close()
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		if s.verbose {
			log.Printf("[TLS] client handshake failed for %s: %v", host, err)
		}
		tlsConn.Close()
		return
	}

	go func() {
		defer tlsConn.Close()
		s.serveHTTPStream(tlsConn, "https", host)
	}()
}

// serveHTTPStream reads HTTP/1.x requests from a hijacked TLS or SOCKS5 stream
// and forwards each request through the encrypted Apps Script relay.
func (s *Server) serveHTTPStream(conn net.Conn, scheme, defaultHost string) {
	reader := bufio.NewReader(conn)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}

		reqHost := req.Host
		if reqHost == "" {
			reqHost = defaultHost
		}
		targetURL := fmt.Sprintf("%s://%s%s", scheme, reqHost, req.URL.RequestURI())
		s.writeStreamResponse(conn, req, targetURL)
		_ = req.Body.Close()

		if req.Close {
			return
		}
	}
}

func (s *Server) writeStreamResponse(conn net.Conn, req *http.Request, targetURL string) {
	start := time.Now()
	atomic.AddUint64(&s.reqCount, 1)

	var bodyB64 string
	if req.Body != nil {
		bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, s.maxBody))
		if err == nil && len(bodyBytes) > 0 {
			atomic.AddUint64(&s.bytesOut, uint64(len(bodyBytes)))
			bodyB64 = base64.StdEncoding.EncodeToString(bodyBytes)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	relayResp, err := s.client.Do(ctx, &protocol.RelayRequest{
		Action:  "fetch",
		Method:  req.Method,
		URL:     targetURL,
		Headers: protocol.FilterHeaders(req.Header),
		BodyB64: bodyB64,
		TS:      time.Now().Unix(),
	})
	if err != nil {
		atomic.AddUint64(&s.errCount, 1)
		log.Printf("[ERR] %s %s -> %v", req.Method, targetURL, err)
		errBody := "nimbex relay error: " + err.Error()
		resp := &http.Response{
			StatusCode:    http.StatusBadGateway,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Request:       req,
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader(errBody)),
			ContentLength: int64(len(errBody)),
		}
		resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
		_ = resp.Write(conn)
		return
	}

	respBody, err := base64.StdEncoding.DecodeString(relayResp.BodyB64)
	if err != nil {
		atomic.AddUint64(&s.errCount, 1)
		return
	}
	atomic.AddUint64(&s.bytesIn, uint64(len(respBody)))

	hdr := make(http.Header)
	protocol.CopyResponseHeaders(hdr, relayResp.Headers)
	status := relayResp.Status
	if status <= 0 {
		status = http.StatusOK
	}

	var bodyReader io.ReadCloser
	var contentLen int64
	if status == http.StatusNoContent || status == http.StatusNotModified || req.Method == http.MethodHead {
		bodyReader = http.NoBody
		contentLen = 0
	} else {
		bodyReader = io.NopCloser(bytes.NewReader(respBody))
		contentLen = int64(len(respBody))
	}

	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        hdr,
		Body:          bodyReader,
		ContentLength: contentLen,
	}
	_ = resp.Write(conn)

	if s.verbose {
		log.Printf("[%d] %s %s (%d B, %s)", status, req.Method, targetURL, len(respBody), time.Since(start).Round(time.Millisecond))
	}
}
