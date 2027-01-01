//go:build !windows

package tui

import (
	"os"
	"os/exec"
)

// IsTerminal reports whether stdout is attached to an interactive TTY.
func IsTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// PrepareTerminal puts stdin into single-key non-echo mode on Unix/macOS and
// returns a restore callback that resets terminal state cleanly.
func PrepareTerminal() func() {
	cmd := exec.Command("stty", "-echo", "-icanon", "min", "1", "time", "0")
	cmd.Stdin = os.Stdin
	_ = cmd.Run()

	return func() {
		reset := exec.Command("stty", "echo", "icanon")
		reset.Stdin = os.Stdin
		_ = reset.Run()
		_, _ = os.Stdout.WriteString("\x1b[?25h\x1b[0m\n")
	}
}
