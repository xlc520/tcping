//go:build !windows

package main

// detectWindowsLanguage is a no-op on non-Windows platforms.
func detectWindowsLanguage() string {
	return "zh-CN"
}
