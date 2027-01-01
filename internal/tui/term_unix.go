//go:build !windows

package tui

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// IsTerminal reports whether stdout is attached to an interactive TTY.
func IsTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// TermSize returns the current Unix/macOS terminal width and height via stty.
func TermSize() (int, int) {
	cmd := exec.Command("stty", "size")
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	if err != nil {
		return 100, 30
	}
	parts := strings.Fields(strings.TrimSpace(string(out)))
	if len(parts) != 2 {
		return 100, 30
	}
	ht, err1 := strconv.Atoi(parts[0])
	w, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || w < 60 || ht < 20 {
		return 100, 30
	}
	return w, ht
}

// PrepareTerminal puts stdin into single-key non-echo mode on Unix/macOS and
// enters the alternate screen buffer. Returns a restore callback.
func PrepareTerminal() func() {
	cmd := exec.Command("stty", "-echo", "-icanon", "min", "1", "time", "0")
	cmd.Stdin = os.Stdin
	_ = cmd.Run()

	_, _ = os.Stdout.WriteString(ansiAltOn + ansiHideCur)

	return func() {
		_, _ = os.Stdout.WriteString(ansiShowCur + ansiReset + ansiAltOff)
		reset := exec.Command("stty", "echo", "icanon")
		reset.Stdin = os.Stdin
		_ = reset.Run()
	}
}
