package transport

import (
	"context"
	"errors"
	"fmt"
	"sync"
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

// AutoTune automatically finds the fastest working path to Google Apps Script
// WITHOUT disrupting active traffic while probing candidates:
//  1. Active config (Direct by default)
//  2. Direct + TLS ClientHello Fragmentation
//  3. Built-in Google Edge IPs + script.google.com SNI + Fragmentation (parallel)
//  4. Built-in Google Edge IPs + Fronting SNIs (parallel, first-winner wins)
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

	// Stage 1: Test Direct (cleanest and fastest when ISP allows script.google.com)
	directOpts := baseOpts
	directOpts.EdgeIP = ""
	directOpts.SNI = ""
	directOpts.TLSFragment = false
	emit("Stage 1/4: Testing Direct...")
	if res, ok := c.probeOne(ctx, directOpts, 6*time.Second); ok {
		c.commitWinner(res)
		return res, nil
	}

	// Stage 2: Test Direct + TLS ClientHello Fragmentation
	fragOpts := directOpts
	fragOpts.TLSFragment = true
	emit("Stage 2/4: Testing Direct + TLS Fragment...")
	if res, ok := c.probeOne(ctx, fragOpts, 6*time.Second); ok {
		c.commitWinner(res)
		return res, nil
	}

	edges := EmbeddedEdges()
	probeIPs := edges.EdgeIPs
	if len(probeIPs) > 24 {
		probeIPs = probeIPs[:24]
	}

	// Stage 3: Scan built-in Google Edge IPs + verify top 4 in parallel
	emit(fmt.Sprintf("Stage 3/4: Scanning %d Google Edge IPs...", len(probeIPs)))
	scanResults := ScanEdgeIPs(ctx, probeIPs, "script.google.com", 2500*time.Millisecond, true)

	var stage3Cands []DialOptions
	for _, sr := range scanResults {
		if !sr.Reachable {
			continue
		}
		cand := baseOpts
		cand.EdgeIP = sr.IP
		cand.SNI = ""
		cand.TLSFragment = true
		stage3Cands = append(stage3Cands, cand)
		if len(stage3Cands) >= 4 {
			break
		}
	}
	if len(stage3Cands) > 0 {
		emit(fmt.Sprintf("  Verifying top %d clean Edge IPs in parallel...", len(stage3Cands)))
		if res, ok := c.raceCandidates(ctx, stage3Cands, 6*time.Second); ok {
			c.commitWinner(res)
			return res, nil
		}
	}

	// Stage 4: Race top Fronting SNIs against top 2 reachable Edge IPs in parallel
	topIPs := make([]string, 0, 2)
	for _, sr := range scanResults {
		if sr.Reachable {
			topIPs = append(topIPs, sr.IP)
			if len(topIPs) >= 2 {
				break
			}
		}
	}
	if len(topIPs) == 0 && len(edges.EdgeIPs) > 0 {
		limit := 2
		if len(edges.EdgeIPs) < limit {
			limit = len(edges.EdgeIPs)
		}
		topIPs = edges.EdgeIPs[:limit]
	}

	var stage4Cands []DialOptions
	for _, sni := range edges.SNIs {
		if sni == "script.google.com" {
			continue
		}
		for _, ip := range topIPs {
			cand := baseOpts
			cand.EdgeIP = ip
			cand.SNI = sni
			cand.TLSFragment = true
			stage4Cands = append(stage4Cands, cand)
		}
		if len(stage4Cands) >= 12 {
			break
		}
	}

	if len(stage4Cands) > 0 {
		emit(fmt.Sprintf("Stage 4/4: Racing %d Fronting SNI paths in parallel...", len(stage4Cands)))
		if res, ok := c.raceCandidates(ctx, stage4Cands, 7*time.Second); ok {
			c.commitWinner(res)
			return res, nil
		}
	}

	// Never broke existing live transport; keep previous settings intact.
	return TuneResult{}, errors.New("no working Edge IP / SNI path responded within timeout")
}

func (c *Client) commitWinner(res TuneResult) {
	c.SetDialOptions(res.Options)
	atomic.StoreInt64(&c.lastPingMs, res.Latency.Milliseconds())
	atomic.StoreInt32(&c.consecutiveFails, 0)
}

func (c *Client) probeOne(ctx context.Context, opts DialOptions, timeout time.Duration) (TuneResult, bool) {
	lat, rt, err := c.probeWithOpts(ctx, opts, timeout)
	if err != nil {
		return TuneResult{}, false
	}
	return TuneResult{
		Options: opts,
		Mode:    opts.ModeLabel(),
		Latency: lat,
		Runtime: rt,
	}, true
}

// raceCandidates tests multiple DialOptions concurrently (up to 6 at once) and
// returns immediately on the first candidate that passes encrypted ping -> pong.
func (c *Client) raceCandidates(ctx context.Context, candidates []DialOptions, perAttemptTimeout time.Duration) (TuneResult, bool) {
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	winCh := make(chan TuneResult, 1)
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup

	for _, cand := range candidates {
		wg.Add(1)
		go func(opts DialOptions) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-raceCtx.Done():
				return
			}
			if res, ok := c.probeOne(raceCtx, opts, perAttemptTimeout); ok {
				select {
				case winCh <- res:
					cancelRace()
				default:
				}
			}
		}(cand)
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case winner := <-winCh:
		return winner, true
	case <-doneCh:
		select {
		case winner := <-winCh:
			return winner, true
		default:
			return TuneResult{}, false
		}
	case <-ctx.Done():
		return TuneResult{}, false
	}
}
