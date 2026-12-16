package main

import (
	"embed"

	"github.com/xiak/matrix/app/ui/platform/internal/web"
)

// Next client navigation also needs the underscore-prefixed segment files.
//
//go:embed all:assets
var content embed.FS

func main() {
	web.Main(content)
}
