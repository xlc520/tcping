package main

import (
	"os"
	"testing"
)

// TestMain initializes i18n for all tests, using English as the test language.
func TestMain(m *testing.M) {
	initI18n("en")
	os.Exit(m.Run())
}
