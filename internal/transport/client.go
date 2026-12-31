package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nimbex/nimbex/internal/crypto"
	"github.com/nimbex/nimbex/internal/protocol"
)

const cooldownDuration = 45 * time.Second

type endpointState struct {
	url           string
	cooldownUntil time.Time
	lastErr       string
}

// Client manages encrypted communication with one or more Google Apps Script deployments.
type Client struct {
	cipher     *crypto.Cipher
	httpClient *http.Client
	maxBody    int64

	mu        sync.Mutex
	endpoints []*endpointState
	rr        uint64
}

// NewClient constructs a pooled Apps Script transport client.
func NewClient(secretHex string, endpoints []string, timeout time.Duration, maxBodyMB int, dialOpts DialOptions) (*Client, error) {
	cipher, err := crypto.NewCipher(secretHex)
	if err != nil {
		return nil, err
	}
	if len(endpoints) == 0 {
		return nil, errors.New("at least one endpoint is required")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if maxBodyMB <= 0 {
		maxBodyMB = 20
	}

	tr := &http.Transport{
		DialContext:           NewDialContext(dialOpts),
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}

	eps := make([]*endpointState, len(endpoints))
	for i, ep := range endpoints {
		eps[i] = &endpointState{url: ep}
	}

	return &Client{
		cipher: cipher,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
		maxBody:   int64(maxBodyMB) * 1024 * 1024,
		endpoints: eps,
	}, nil
}

// PingResult reports latency and status for a single Apps Script endpoint.
type PingResult struct {
	Endpoint string
	Latency  time.Duration
	Runtime  string
	Err      error
}

// PingAll tests every configured Apps Script deployment concurrently.
func (c *Client) PingAll(ctx context.Context) []PingResult {
	results := make([]PingResult, len(c.endpoints))
	var wg sync.WaitGroup
	for i, ep := range c.endpoints {
		wg.Add(1)
		go func(idx int, url string) {
			defer wg.Done()
			start := time.Now()
			resp, err := c.sendToEndpoint(ctx, url, &protocol.RelayRequest{
				Action: "ping",
				TS:     time.Now().Unix(),
			})
			res := PingResult{
				Endpoint: url,
				Latency:  time.Since(start),
				Err:      err,
			}
			if err == nil && resp != nil {
				res.Runtime = resp.Runtime
			}
			results[idx] = res
		}(i, ep.url)
	}
	wg.Wait()
	return results
}

// Do sends an encrypted RelayRequest across the endpoint pool with automatic failover.
func (c *Client) Do(ctx context.Context, req *protocol.RelayRequest) (*protocol.RelayResponse, error) {
	if req.TS == 0 {
		req.TS = time.Now().Unix()
	}

	n := len(c.endpoints)
	startIdx := int(atomic.AddUint64(&c.rr, 1)-1) % n

	var lastErr error
	for attempt := 0; attempt < n; attempt++ {
		ep := c.pickEndpoint(startIdx, attempt)
		resp, err := c.sendToEndpoint(ctx, ep.url, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if shouldCooldown(err) {
			c.markCooldown(ep, err)
		}
	}

	return nil, fmt.Errorf("all %d Apps Script endpoint(s) failed; last error: %w", n, lastErr)
}

func (c *Client) pickEndpoint(startIdx, attempt int) *endpointState {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	n := len(c.endpoints)
	// First prefer an endpoint not currently in cooldown.
	for i := attempt; i < n; i++ {
		cand := c.endpoints[(startIdx+i)%n]
		if now.After(cand.cooldownUntil) {
			return cand
		}
	}
	// If all are cooling down, fall back to round-robin anyway.
	return c.endpoints[(startIdx+attempt)%n]
}

func (c *Client) markCooldown(ep *endpointState, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ep.cooldownUntil = time.Now().Add(cooldownDuration)
	ep.lastErr = err.Error()
}

func shouldCooldown(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "429") ||
		strings.Contains(msg, "quota") ||
		strings.Contains(msg, "service invoked too many times") ||
		strings.Contains(msg, "http 5")
}

func (c *Client) sendToEndpoint(ctx context.Context, endpointURL string, req *protocol.RelayRequest) (*protocol.RelayResponse, error) {
	plain, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	sealed, err := c.cipher.Seal(plain)
	if err != nil {
		return nil, fmt.Errorf("encrypt request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(sealed))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "text/plain; charset=utf-8")
	httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("post to apps script: %w", err)
	}
	defer httpResp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, c.maxBody))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		snippet := strings.TrimSpace(string(bodyBytes))
		if len(snippet) > 160 {
			snippet = snippet[:160] + "..."
		}
		return nil, fmt.Errorf("apps script HTTP %d: %s", httpResp.StatusCode, snippet)
	}

	raw := strings.TrimSpace(string(bodyBytes))
	if strings.HasPrefix(raw, "<!DOCTYPE") || strings.HasPrefix(raw, "<html") {
		return nil, errors.New("apps script returned HTML (check deployment access is set to 'Anyone' or daily quota exceeded)")
	}

	decrypted, err := c.cipher.Open(raw)
	if err != nil {
		if len(raw) < 120 {
			return nil, fmt.Errorf("relay rejected request (%q): %w", raw, err)
		}
		return nil, fmt.Errorf("decrypt relay response: %w", err)
	}

	var relayResp protocol.RelayResponse
	if err := json.Unmarshal(decrypted, &relayResp); err != nil {
		return nil, fmt.Errorf("unmarshal relay response: %w", err)
	}
	if relayResp.Error != "" {
		return &relayResp, fmt.Errorf("relay error: %s", relayResp.Error)
	}
	return &relayResp, nil
}
