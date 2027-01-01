//go:build windows

package tui

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetStdHandle   = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

const (
	stdInputHandle  = ^uintptr(9)  // -10
	stdOutputHandle = ^uintptr(10) // -11

	enableProcessedInput            = 0x0001
	enableLineInput                 = 0x0002
	enableEchoInput                 = 0x0004
	enableVirtualTerminalProcessing = 0x0004
)

// IsTerminal reports whether stdout is attached to an interactive console.
func IsTerminal() bool {
	h, _, _ := procGetStdHandle.Call(stdOutputHandle)
	if h == 0 || h == ^uintptr(0) {
		return false
	}
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

// PrepareTerminal enables ANSI escape sequences on Windows and puts stdin into
// single-key mode (while preserving Ctrl+C). Returns a restore callback.
func PrepareTerminal() func() {
	var restores []func()

	// Enable ANSI Virtual Terminal processing on stdout
	if hOut, _, _ := procGetStdHandle.Call(stdOutputHandle); hOut != 0 && hOut != ^uintptr(0) {
		var origOut uint32
		if r, _, _ := procGetConsoleMode.Call(hOut, uintptr(unsafe.Pointer(&origOut))); r != 0 {
			newOut := origOut | enableVirtualTerminalProcessing
			_, _, _ = procSetConsoleMode.Call(hOut, uintptr(newOut))
			restores = append(restores, func() {
				_, _, _ = procSetConsoleMode.Call(hOut, uintptr(origOut))
			})
		}
	}

	// Put stdin into single-character mode (no line buffering, no echo, keep Ctrl+C)
	if hIn, _, _ := procGetStdHandle.Call(stdInputHandle); hIn != 0 && hIn != ^uintptr(0) {
		var origIn uint32
		if r, _, _ := procGetConsoleMode.Call(hIn, uintptr(unsafe.Pointer(&origIn))); r != 0 {
			newIn := (origIn &^ (enableLineInput | enableEchoInput)) | enableProcessedInput
			_, _, _ = procSetConsoleMode.Call(hIn, uintptr(newIn))
			restores = append(restores, func() {
				_, _, _ = procSetConsoleMode.Call(hIn, uintptr(origIn))
			})
		}
	}

	return func() {
		for _, fn := range restores {
			fn()
		}
		_, _ = os.Stdout.WriteString("\x1b[?25h\x1b[0m\n")
	}
}
