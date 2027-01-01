package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	ansiReset    = "\x1b[0m"
	ansiBold     = "\x1b[1m"
	ansiDim      = "\x1b[2m"
	ansiCyan     = "\x1b[36m"
	ansiGreen    = "\x1b[32m"
	ansiYellow   = "\x1b[33m"
	ansiRed      = "\x1b[31m"
	ansiMagenta  = "\x1b[35m"
	ansiWhite    = "\x1b[97m"
	ansiHome     = "\x1b[H"
	ansiClrLine  = "\x1b[K"
	ansiClrBelow = "\x1b[J"
	ansiClearAll = "\x1b[2J\x1b[H"
	ansiHideCur  = "\x1b[?25l"
)

// LogEntry represents a single line in the TUI live traffic/event feed.
type LogEntry struct {
	Time  string
	Level string // "OK", "CACHE", "AUTO", "ERR", "INFO"
	Text  string
}

// Snapshot holds live metrics rendered on each TUI frame.
type Snapshot struct {
	Version      string
	Online       bool
	Tuning       bool
	Mode         string
	EdgeIP       string
	SNI          string
	Fragment     bool
	Endpoints    int
	PingLatency  time.Duration
	SocksAddr    string
	HTTPAddr     string
	CAStatus     string
	Requests     uint64
	CacheHits    uint64
	Errors       uint64
	BytesIn      uint64
	BytesOut     uint64
	EmbeddedInfo string
}

// Actions wires interactive TUI hotkeys to the running proxy and transport.
type Actions struct {
	GetSnapshot  func() Snapshot
	OnAutoScan   func()
	OnToggleFrag func()
	OnPing       func()
	OnInstallCA  func()
	OnClearCache func()
	OnQuit       func()
}

// Dashboard renders the live interactive Nimbex Terminal UI.
type Dashboard struct {
	actions   Actions
	startedAt time.Time

	mu      sync.Mutex
	logs    []LogEntry
	maxLogs int
	dirty   chan struct{}
}

// NewDashboard creates a new TUI Dashboard.
func NewDashboard(actions Actions) *Dashboard {
	return &Dashboard{
		actions:   actions,
		startedAt: time.Now(),
		logs:      make([]LogEntry, 0, 14),
		maxLogs:   10,
		dirty:     make(chan struct{}, 1),
	}
}

// AddLog appends a log line to the live feed and triggers a redraw.
func (d *Dashboard) AddLog(level, text string) {
	d.mu.Lock()
	entry := LogEntry{
		Time:  time.Now().Format("15:04:05"),
		Level: level,
		Text:  text,
	}
	d.logs = append(d.logs, entry)
	if len(d.logs) > d.maxLogs {
		d.logs = d.logs[len(d.logs)-d.maxLogs:]
	}
	d.mu.Unlock()
	d.TriggerRedraw()
}

// TriggerRedraw schedules an immediate TUI frame update.
func (d *Dashboard) TriggerRedraw() {
	select {
	case d.dirty <- struct{}{}:
	default:
	}
}

// Run starts the TUI render loop and keyboard listener until ctx is canceled or 'q' is pressed.
func (d *Dashboard) Run(ctx context.Context) {
	restore := PrepareTerminal()
	defer restore()

	_, _ = os.Stdout.WriteString(ansiClearAll + ansiHideCur)
	d.render()

	// Keyboard reader goroutine
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil || n == 0 {
				return
			}
			ch := buf[0]
			switch ch {
			case 'q', 'Q', 3: // q or Ctrl+C
				if d.actions.OnQuit != nil {
					d.actions.OnQuit()
				}
				return
			case 'r', 'R':
				if d.actions.OnAutoScan != nil {
					go d.actions.OnAutoScan()
				}
			case 'f', 'F':
				if d.actions.OnToggleFrag != nil {
					go d.actions.OnToggleFrag()
				}
			case 'p', 'P':
				if d.actions.OnPing != nil {
					go d.actions.OnPing()
				}
			case 'c', 'C':
				if d.actions.OnInstallCA != nil {
					go d.actions.OnInstallCA()
				}
			case 'x', 'X':
				if d.actions.OnClearCache != nil {
					go d.actions.OnClearCache()
				}
			}
		}
	}()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.render()
		case <-d.dirty:
			d.render()
		}
	}
}

func (d *Dashboard) render() {
	if d.actions.GetSnapshot == nil {
		return
	}
	snap := d.actions.GetSnapshot()
	uptime := time.Since(d.startedAt).Round(time.Second)

	var statusBadge string
	switch {
	case snap.Tuning:
		statusBadge = ansiYellow + ansiBold + "◌ TUNING" + ansiReset
	case snap.Online:
		statusBadge = ansiGreen + ansiBold + "● ONLINE" + ansiReset
	default:
		statusBadge = ansiRed + ansiBold + "✕ CHECKING" + ansiReset
	}

	fragText := ansiDim + "OFF" + ansiReset
	if snap.Fragment {
		fragText = ansiGreen + "ON" + ansiReset
	}

	sniText := snap.SNI
	if sniText == "" {
		sniText = "script.google.com"
	}
	edgeText := snap.EdgeIP
	if edgeText == "" {
		edgeText = "Auto / Direct"
	}
	pingText := "—"
	if snap.PingLatency > 0 {
		pingText = snap.PingLatency.Round(time.Millisecond).String()
	}

	cachePct := 0
	if snap.Requests > 0 {
		cachePct = int((snap.CacheHits * 100) / snap.Requests)
	}

	var b strings.Builder
	b.Grow(2048)
	b.WriteString(ansiHome)

	// Compact 72-column layout (never wraps or clips in standard 80-col Windows/Linux terminals)
	const rule = "──────────────────────────────────────────────────────────────────────"

	b.WriteString(ansiCyan + ansiBold + "╭" + rule + "╮" + ansiReset + ansiClrLine + "\n")
	b.WriteString(fmt.Sprintf(ansiCyan+"│ "+ansiWhite+ansiBold+"NIMBEX"+ansiReset+" %-9s %s  "+ansiDim+"Up: %-8s  EP: %d  (%s)"+ansiReset+ansiClrLine+"\n",
		trunc(snap.Version, 9), statusBadge, uptime.String(), snap.Endpoints, trunc(snap.EmbeddedInfo, 24)))
	b.WriteString(ansiCyan + "╰" + rule + "╯" + ansiReset + ansiClrLine + "\n")

	// Transport section
	b.WriteString(ansiBold + " TRANSPORT" + ansiReset + ansiClrLine + "\n")
	b.WriteString(fmt.Sprintf("  Mode:   "+ansiCyan+"%-40s"+ansiReset+" Ping: "+ansiWhite+"%s"+ansiReset+ansiClrLine+"\n",
		trunc(snap.Mode, 40), pingText))
	b.WriteString(fmt.Sprintf("  Edge:   %-18s SNI: %-20s Frag: %s"+ansiClrLine+"\n",
		trunc(edgeText, 18), trunc(sniText, 20), fragText))
	b.WriteString(ansiClrLine + "\n")

	// Proxies & Stats
	b.WriteString(ansiBold + " PROXIES & STATS" + ansiReset + ansiClrLine + "\n")
	socksLine := "disabled"
	if snap.SocksAddr != "" {
		socksLine = "socks5h://" + snap.SocksAddr
	}
	b.WriteString(fmt.Sprintf("  SOCKS5: "+ansiGreen+"%-23s"+ansiReset+" Reqs: "+ansiWhite+"%-5d"+ansiReset+" Cache: "+ansiMagenta+"%d(%d%%)"+ansiReset+" Err: "+ansiRed+"%d"+ansiReset+ansiClrLine+"\n",
		trunc(socksLine, 23), snap.Requests, snap.CacheHits, cachePct, snap.Errors))
	b.WriteString(fmt.Sprintf("  HTTP:   "+ansiGreen+"%-23s"+ansiReset+" Down: "+ansiCyan+"%-9s"+ansiReset+" Up: "+ansiCyan+"%s"+ansiReset+ansiClrLine+"\n",
		trunc("http://"+snap.HTTPAddr, 23), formatBytes(snap.BytesIn), formatBytes(snap.BytesOut)))
	b.WriteString(fmt.Sprintf("  CA:     %s"+ansiClrLine+"\n", trunc(snap.CAStatus, 62)))
	b.WriteString(ansiClrLine + "\n")

	// Live Feed
	b.WriteString(ansiBold + " LIVE TRAFFIC & EVENTS" + ansiReset + ansiClrLine + "\n")
	b.WriteString(ansiDim + " " + rule + ansiReset + ansiClrLine + "\n")

	d.mu.Lock()
	logsCopy := make([]LogEntry, len(d.logs))
	copy(logsCopy, d.logs)
	d.mu.Unlock()

	if len(logsCopy) == 0 {
		b.WriteString(ansiDim + "  Waiting for traffic on SOCKS5 / HTTP proxy..." + ansiReset + ansiClrLine + "\n")
	} else {
		for _, entry := range logsCopy {
			color := ansiWhite
			switch entry.Level {
			case "OK":
				color = ansiGreen
			case "CACHE":
				color = ansiMagenta
			case "AUTO":
				color = ansiCyan
			case "ERR":
				color = ansiRed
			case "INFO":
				color = ansiYellow
			}
			b.WriteString(fmt.Sprintf("  "+ansiDim+"%s"+ansiReset+" "+color+"[%-5s]"+ansiReset+" %s"+ansiClrLine+"\n",
				entry.Time, entry.Level, trunc(entry.Text, 54)))
		}
	}

	for i := len(logsCopy); i < d.maxLogs; i++ {
		b.WriteString(ansiClrLine + "\n")
	}

	// Compact Hotkey Footer
	b.WriteString(ansiDim + " " + rule + ansiReset + ansiClrLine + "\n")
	b.WriteString(" " +
		ansiCyan + "[r]" + ansiReset + "Scan " +
		ansiCyan + "[f]" + ansiReset + "Frag " +
		ansiCyan + "[p]" + ansiReset + "Ping " +
		ansiCyan + "[c]" + ansiReset + "CA " +
		ansiCyan + "[x]" + ansiReset + "ClearCache " +
		ansiRed + "[q]" + ansiReset + "Quit" + ansiClrLine + "\n")
	b.WriteString(ansiClrBelow)

	_, _ = os.Stdout.WriteString(b.String())
}

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func formatBytes(n uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.2f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
