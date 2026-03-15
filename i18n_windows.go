//go:build windows

package main

import (
	"fmt"
	"syscall"
)

// detectWindowsLanguage detects the user's language on Windows.
func detectWindowsLanguage() string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetUserDefaultUILanguage")

	ret, _, _ := proc.Call()
	langID := uint16(ret)

	// Map Windows language IDs to locale strings
	switch langID & 0xFF {
	case 0x04: // Chinese
		sublang := langID >> 10
		if sublang == 1 { // Simplified Chinese
			return "zh-CN"
		}
		return "zh-CN" // default Chinese to zh-CN
	case 0x09: // English
		return "en"
	default:
		return fmt.Sprintf("0x%04x", langID)
	}
}
