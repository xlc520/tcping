//go:build windows

package main

import (
	"fmt"
	"syscall"
)

// detectWindowsLanguage 检测 Windows 用户界面语言。
func detectWindowsLanguage() string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetUserDefaultUILanguage")

	ret, _, _ := proc.Call()
	langID := uint16(ret)

	// 将 Windows 语言 ID 映射为 locale 字符串。
	switch langID & 0xFF {
	case 0x04: // 中文
		sublang := langID >> 10
		if sublang == 1 { // 简体中文
			return "zh-CN"
		}
		return "zh-CN" // 默认中文为 zh-CN
	case 0x09: // 英文
		return "en"
	default:
		return fmt.Sprintf("0x%04x", langID)
	}
}
