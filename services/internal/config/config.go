// Package config holds the product name and version. They are set at build time
// from config/vaultos.conf (the one place the name lives) via -ldflags -X.
package config

var (
	OSName  = "VaultOS"
	OSID    = "vaultos"
	Version = "dev"
)
