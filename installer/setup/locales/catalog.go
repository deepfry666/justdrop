// Package locales registers Simplified Chinese UI strings for MyGo controls
// (such as text input context menus in the installer).
package locales

import (
	"embed"

	"github.com/egoist/mygo/i18n"

	// MyGo's built-in Simplified Chinese strings.
	_ "github.com/egoist/mygo/locales/zh-Hans"
)

//go:embed *.json
var files embed.FS

// Catalog holds the Simplified Chinese message catalog for the installer.
var Catalog *i18n.Catalog

func init() {
	var err error
	if Catalog, err = i18n.NewCatalog(files, "zh-Hans"); err != nil {
		panic(err)
	}
	i18n.Register(Catalog)
}
