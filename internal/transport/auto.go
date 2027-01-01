package transport

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// TuneResult reports the winning transport mode selected by AutoTune.
type TuneResult struct {
	Options DialOptions
	Mode    string
	Latency time.Duration
	Runtime string
}

// AutoTune automatically finds the fastest working path to Google Apps Script:
//  1. Current settings (usually Direct)
//  2. Direct + TLS ClientHello Fragmentation
//  3. Built-in Google Edge IPs + script.google.com SNI + Fragmentation
//  4. Built-in Google Edge IPs + Fronting SNIs (www.google.com, fonts.googleapis.com, ...)
func (c *Client) AutoTune(ctx context.Context, logFn func(string)) (TuneResult, error) {
	if !atomic.CompareAndSwapInt32(&c.tuning, 0, 1) {
		return TuneResult{}, errors.New("auto-tune already in progress")
	}
	defer atomic.StoreInt32(&c.tuning, 0)
	atomic.StoreInt64(&c.lastTuneUnix, time.Now().Unix())
	return c.runAutoTuneLocked(ctx, logFn)
}

func (c *Client) runAutoTuneLocked(ctx context.Context, logFn func(string)) (TuneResult, error) {
	emit := func(msg string) {
		if logFn != nil {
			logFn(msg)
		}
	}

	baseOpts := c.GetDialOptions()
	if baseOpts.FragmentBytes <= 0 {
		baseOpts.FragmentBytes = 40
	}
	if baseOpts.FragmentDelayMs <= 0 {
		baseOpts.FragmentDelayMs = 15
	}

	// Stage 1: Try current configuration (Direct by default)
	emit("Stage 1/4: Testing " + baseOpts.ModeLabel() + "...")
	if res, ok := c.tryCandidate(ctx, baseOpts, 7*time.Second); ok {
		return res, nil
	}

	// Stage 2: Try Direct + TLS Fragmentation
	if !baseOpts.TLSFragment || baseOpts.EdgeIP != "" {
		fragOpts := baseOpts
		fragOpts.EdgeIP = ""
		fragOpts.SNI = ""
		fragOpts.TLSFragment = true
		emit("Stage 2/4: Testing Direct + TLS Fragment...")
		if res, ok := c.tryCandidate(ctx, fragOpts, 7*time.Second); ok {
			return res, nil
		}
	}

	edges := EmbeddedEdges()

	// Stage 3: Scan built-in Google Edge IPs with script.google.com SNI + TLS Fragment
	emit(fmt.Sprintf("Stage 3/4: Scanning %d built-in Google Edge IPs...", len(edges.EdgeIPs)))
	scanResults := ScanEdgeIPs(ctx, edges.EdgeIPs, "script.google.com", 3*time.Second, true)
	tested := 0
	for _, sr := range scanResults {
		if !sr.Reachable {
			continue
		}
		cand := baseOpts
		cand.EdgeIP = sr.IP
		cand.SNI = ""
		cand.TLSFragment = true
		emit(fmt.Sprintf("  Verifying Edge %s (%s)...", sr.IP, sr.Latency.Round(time.Millisecond)))
		if res, ok := c.tryCandidate(ctx, cand, 7*time.Second); ok {
			return res, nil
		}
		tested++
		if tested >= 3 {
			break
		}
	}

	// Stage 4: Try built-in Google Fronting SNIs against top reachable Edge IPs
	emit(fmt.Sprintf("Stage 4/4: Probing %d built-in Google Fronting SNIs...", len(edges.SNIs)))
	topIPs := make([]string, 0, 3)
	for _, sr := range scanResults {
		if sr.Reachable {
			topIPs = append(topIPs, sr.IP)
			if len(topIPs) >= 3 {
				break
			}
		}
	}
	if len(topIPs) == 0 && len(edges.EdgeIPs) > 0 {
		limit := 3
		if len(edges.EdgeIPs) < limit {
			limit = len(edges.EdgeIPs)
		}
		topIPs = edges.EdgeIPs[:limit]
	}

	for _, sni := range edges.SNIs {
		if sni == "script.google.com" {
			continue
		}
		for _, ip := range topIPs {
			if ctx.Err() != nil {
				return TuneResult{}, ctx.Err()
			}
			cand := baseOpts
			cand.EdgeIP = ip
			cand.SNI = sni
			cand.TLSFragment = true
			if res, ok := c.tryCandidate(ctx, cand, 5*time.Second); ok {
				return res, nil
			}
		}
	}

	// Restore original options if nothing succeeded
	c.SetDialOptions(baseOpts)
	return TuneResult{}, errors.New("no working Google Edge IP / SNI path responded to ping")
}

func (c *Client) tryCandidate(ctx context.Context, opts DialOptions, timeout time.Duration) (TuneResult, bool) {
	c.SetDialOptions(opts)
	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := c.PingAll(pingCtx)
	for _, r := range results {
		if r.Err == nil {
			return TuneResult{
				Options: opts,
				Mode:    opts.ModeLabel(),
				Latency: r.Latency,
				Runtime: r.Runtime,
			}, true
		}
	}
	return TuneResult{}, false
}
