//go:build !windows

package main

// detectWindowsLanguage 在非 Windows 平台上不执行任何操作。
func detectWindowsLanguage() string {
	return "zh-CN"
}
