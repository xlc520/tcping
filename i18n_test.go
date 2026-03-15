package main

import (
	"os"
	"testing"
)

// TestMain 为所有测试初始化 i18n，并使用英文作为测试语言。
func TestMain(m *testing.M) {
	initI18n("en")
	os.Exit(m.Run())
}
