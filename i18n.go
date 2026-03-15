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

// initI18n 使用指定语言初始化 i18n 系统。
func initI18n(lang string) {
	bundle := i18n.NewBundle(language.English)
	bundle.RegisterUnmarshalFunc("json", json.Unmarshal)

	// 加载英文作为默认/回退语言。
	if _, err := bundle.LoadMessageFileFS(localeFS, "locales/en.json"); err != nil {
		// 英文必须可用，否则回退为消息 ID。
		fmt.Fprintf(os.Stderr, "Warning: failed to load English locale: %v\n", err)
	}

	// 若不是英文，则尝试加载请求的语言。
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

// T 根据消息 ID 翻译文本，可选传入模板数据。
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

// Tp 根据消息 ID 翻译文本，支持复数。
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

// preScanLang 在 flag.Parse() 之前扫描 os.Args 中的 -L 或 --lang。
// 这样可使 flag 的描述本地化。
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

// detectLanguage 从环境变量中检测系统语言。
func detectLanguage() string {
	// 优先检查 LANGUAGE（Linux 常用）。
	if lang := os.Getenv("LANGUAGE"); lang != "" {
		return normalizeLang(strings.Split(lang, ":")[0])
	}

	// 检查 LC_ALL。
	if lang := os.Getenv("LC_ALL"); lang != "" {
		return normalizeLang(lang)
	}

	// 检查 LC_MESSAGES。
	if lang := os.Getenv("LC_MESSAGES"); lang != "" {
		return normalizeLang(lang)
	}

	// 检查 LANG。
	if lang := os.Getenv("LANG"); lang != "" {
		return normalizeLang(lang)
	}

	// Windows：通过系统 API 检测。
	if runtime.GOOS == "windows" {
		return detectWindowsLanguage()
	}

	return "zh-CN"
}

// normalizeLang 将类似 "zh_CN.UTF-8" 的 locale 字符串转换为 "zh-CN"。
func normalizeLang(lang string) string {
	// 去除编码后缀（例如 ".UTF-8"）。
	if idx := strings.Index(lang, "."); idx != -1 {
		lang = lang[:idx]
	}

	// 将下划线替换为连字符。
	lang = strings.ReplaceAll(lang, "_", "-")

	// 处理常见别名。
	switch strings.ToLower(lang) {
	case "zh", "zh-hans":
		return "zh-CN"
	case "zh-hant", "zh-tw", "zh-hk":
		return "zh-CN" // 暂时回退到 zh-CN
	case "c", "posix", "":
		return "en"
	}

	return lang
}
