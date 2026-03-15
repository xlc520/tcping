package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

//go:embed locales/*.json
var localeFS embed.FS

var localizer *i18n.Localizer

// initI18n initializes the i18n system with the given language.
func initI18n(lang string) {
	bundle := i18n.NewBundle(language.English)
	bundle.RegisterUnmarshalFunc("json", json.Unmarshal)

	// Load English as the default/fallback language
	if _, err := bundle.LoadMessageFileFS(localeFS, "locales/en.json"); err != nil {
		// English must be available; if not, fallback to raw message IDs
		fmt.Fprintf(os.Stderr, "Warning: failed to load English locale: %v\n", err)
	}

	// Try to load the requested language if it's not English
	if lang != "" && lang != "en" {
		filename := fmt.Sprintf("locales/%s.json", lang)
		if _, err := bundle.LoadMessageFileFS(localeFS, filename); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: locale %q not found, falling back to English.\n", lang)
			lang = "en"
		}
	}

	if lang == "" {
		lang = "en"
	}

	localizer = i18n.NewLocalizer(bundle, lang, "en")
}

// T translates a message by ID with optional template data.
func T(id string, data ...map[string]interface{}) string {
	cfg := &i18n.LocalizeConfig{
		MessageID: id,
	}
	if len(data) > 0 && data[0] != nil {
		cfg.TemplateData = data[0]
	}

	msg, err := localizer.Localize(cfg)
	if err != nil {
		return id
	}
	return msg
}

// Tp translates a message by ID with plural support.
func Tp(id string, count interface{}, data ...map[string]interface{}) string {
	cfg := &i18n.LocalizeConfig{
		MessageID:   id,
		PluralCount: count,
	}
	if len(data) > 0 && data[0] != nil {
		cfg.TemplateData = data[0]
	}

	msg, err := localizer.Localize(cfg)
	if err != nil {
		return id
	}
	return msg
}

// preScanLang scans os.Args for -L or --lang before flag.Parse().
// This allows flag descriptions to be localized.
func preScanLang(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-L" || arg == "--lang" {
			if i+1 < len(args) {
				return normalizeLang(args[i+1])
			}
		}
		if strings.HasPrefix(arg, "-L=") {
			return normalizeLang(strings.TrimPrefix(arg, "-L="))
		}
		if strings.HasPrefix(arg, "--lang=") {
			return normalizeLang(strings.TrimPrefix(arg, "--lang="))
		}
	}
	return detectLanguage()
}

// detectLanguage detects the system language from environment variables.
func detectLanguage() string {
	// Check LANGUAGE first (common on Linux)
	if lang := os.Getenv("LANGUAGE"); lang != "" {
		return normalizeLang(strings.Split(lang, ":")[0])
	}

	// Check LC_ALL
	if lang := os.Getenv("LC_ALL"); lang != "" {
		return normalizeLang(lang)
	}

	// Check LC_MESSAGES
	if lang := os.Getenv("LC_MESSAGES"); lang != "" {
		return normalizeLang(lang)
	}

	// Check LANG
	if lang := os.Getenv("LANG"); lang != "" {
		return normalizeLang(lang)
	}

	// Windows: check via system API
	if runtime.GOOS == "windows" {
		return detectWindowsLanguage()
	}

	return "zh-CN"
}

// normalizeLang converts locale strings like "zh_CN.UTF-8" to "zh-CN".
func normalizeLang(lang string) string {
	// Strip encoding suffix (e.g., ".UTF-8")
	if idx := strings.Index(lang, "."); idx != -1 {
		lang = lang[:idx]
	}

	// Replace underscore with hyphen
	lang = strings.ReplaceAll(lang, "_", "-")

	// Handle common aliases
	switch strings.ToLower(lang) {
	case "zh", "zh-hans":
		return "zh-CN"
	case "zh-hant", "zh-tw", "zh-hk":
		return "zh-CN" // fallback to zh-CN for now
	case "c", "posix", "":
		return "en"
	}

	return lang
}
