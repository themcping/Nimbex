package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ANSI escape codes (256-color / standard SGR supported across Windows Terminal, cmd, macOS, Linux).
const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiCyan    = "\x1b[36m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiRed     = "\x1b[31m"
	ansiMagenta = "\x1b[35m"
	ansiWhite   = "\x1b[97m"
	ansiClear   = "\x1b[2J\x1b[H"
	ansiHideCur = "\x1b[?25l"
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
	GetSnapshot    func() Snapshot
	OnAutoScan     func()
	OnToggleFrag   func()
	OnPing         func()
	OnInstallCA    func()
	OnClearCache   func()
	OnQuit         func()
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
		maxLogs:   12,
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

	_, _ = os.Stdout.WriteString(ansiHideCur)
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
		statusBadge = ansiYellow + ansiBold + "◌ AUTO-TUNING" + ansiReset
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
		sniText = "script.google.com (default)"
	}
	edgeText := snap.EdgeIP
	if edgeText == "" {
		edgeText = "Auto / Direct DNS"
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
	b.WriteString(ansiClear)

	// Top Banner
	b.WriteString(ansiCyan + ansiBold + "╭──────────────────────────────────────────────────────────────────────────────╮\n" + ansiReset)
	b.WriteString(fmt.Sprintf(ansiCyan+"│ "+ansiWhite+ansiBold+"NIMBEX"+ansiReset+" %-10s  %s   "+ansiDim+"Uptime: %-10s  Endpoints: %d"+ansiReset+"\n",
		snap.Version, statusBadge, uptime.String(), snap.Endpoints))
	b.WriteString(ansiCyan + "╰──────────────────────────────────────────────────────────────────────────────╯\n" + ansiReset)

	// Transport & Auto-SNI Section
	b.WriteString(ansiBold + " TRANSPORT & AUTO-SNI" + ansiReset + ansiDim + "  (" + snap.EmbeddedInfo + ")" + ansiReset + "\n")
	b.WriteString(fmt.Sprintf("  Mode:      "+ansiCyan+"%s"+ansiReset+"   │  Ping: "+ansiWhite+"%s"+ansiReset+"   │  TLS Fragment: %s\n",
		snap.Mode, pingText, fragText))
	b.WriteString(fmt.Sprintf("  Edge IP:   %-26s  │  SNI:  %s\n", edgeText, sniText))
	b.WriteString("\n")

	// Proxies & Traffic Stats
	b.WriteString(ansiBold + " LOCAL PROXIES & LIVE STATS" + ansiReset + "\n")
	socksLine := "disabled"
	if snap.SocksAddr != "" {
		socksLine = "socks5h://" + snap.SocksAddr
	}
	b.WriteString(fmt.Sprintf("  SOCKS5:    "+ansiGreen+"%-26s"+ansiReset+"  │  Reqs:  "+ansiWhite+"%d"+ansiReset+"  Cache: "+ansiMagenta+"%d (%d%%)"+ansiReset+"  Err: "+ansiRed+"%d"+ansiReset+"\n",
		socksLine, snap.Requests, snap.CacheHits, cachePct, snap.Errors))
	b.WriteString(fmt.Sprintf("  HTTP:      "+ansiGreen+"%-26s"+ansiReset+"  │  Down:  "+ansiCyan+"%-10s"+ansiReset+"  Up: "+ansiCyan+"%s"+ansiReset+"\n",
		"http://"+snap.HTTPAddr, formatBytes(snap.BytesIn), formatBytes(snap.BytesOut)))
	b.WriteString(fmt.Sprintf("  Local CA:  %s\n", snap.CAStatus))
	b.WriteString("\n")

	// Live Feed
	b.WriteString(ansiBold + " LIVE TRAFFIC & EVENTS" + ansiReset + "\n")
	b.WriteString(ansiDim + " ──────────────────────────────────────────────────────────────────────────────\n" + ansiReset)

	d.mu.Lock()
	logsCopy := make([]LogEntry, len(d.logs))
	copy(logsCopy, d.logs)
	d.mu.Unlock()

	if len(logsCopy) == 0 {
		b.WriteString(ansiDim + "  Waiting for traffic on SOCKS5 / HTTP proxy...\n" + ansiReset)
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
			text := entry.Text
			if len(text) > 64 {
				text = text[:61] + "..."
			}
			b.WriteString(fmt.Sprintf("  "+ansiDim+"%s"+ansiReset+" "+color+"[%-5s]"+ansiReset+" %s\n",
				entry.Time, entry.Level, text))
		}
	}

	for i := len(logsCopy); i < d.maxLogs; i++ {
		b.WriteString("\n")
	}

	// Hotkey Footer
	b.WriteString(ansiDim + " ──────────────────────────────────────────────────────────────────────────────\n" + ansiReset)
	b.WriteString(" " +
		ansiCyan + "[r]" + ansiReset + " Auto-Scan  " +
		ansiCyan + "[f]" + ansiReset + " Fragment  " +
		ansiCyan + "[p]" + ansiReset + " Ping  " +
		ansiCyan + "[c]" + ansiReset + " Install CA  " +
		ansiCyan + "[x]" + ansiReset + " Clear Cache  " +
		ansiRed + "[q]" + ansiReset + " Quit\n")

	_, _ = os.Stdout.WriteString(b.String())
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
