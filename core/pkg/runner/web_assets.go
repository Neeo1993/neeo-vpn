package runner

import (
	"embed"
	"strings"
)

// Keep one self-contained response for both WebViews. No additional origin,
// fetch, script tag or Android session-token permission is needed.
//
//go:embed web/index.html web/css/*.css web/js/*.js
var webAssets embed.FS

var desktopAppHTML = buildWebDocument()

func buildWebDocument() string {
	read := func(path string) string {
		data, err := webAssets.ReadFile("web/" + path)
		if err != nil {
			panic(err)
		}
		return strings.TrimSuffix(string(data), "\n")
	}
	join := func(ext string, names ...string) string {
		parts := make([]string, len(names))
		for i, name := range names {
			parts[i] = read(ext + "/" + name + "." + ext)
		}
		return strings.Join(parts, "\n\n")
	}
	// CSS cascade order and classic script initialization order are significant.
	css := join("css", "tokens", "layout", "components", "mobile", "antidpi", "tv")
	js := join("js", "i18n", "api", "navigation", "state", "platform", "updates", "connection", "pair", "servers", "configs", "modules", "settings", "logs", "antidpi", "tv", "app")
	return strings.NewReplacer(
		"{{STYLES}}", css,
		"{{SCRIPTS}}", js,
		"{{COUNTRY_URL}}", presetCountryMMDBURL,
		"{{ASN_URL}}", presetASNMMDBURL,
	).Replace(read("index.html"))
}
