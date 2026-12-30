// vault is the single VaultOS service binary. The program name (argv[0], via
// symlinks) selects the role, so one small static binary serves every role.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"vaultos/internal/console"
	"vaultos/internal/desktop"
	"vaultos/internal/gateway"
	"vaultos/internal/sandbox"
	"vaultos/internal/vinit"
)

func main() {
	role := filepath.Base(os.Args[0])
	if role == "vault" && len(os.Args) > 1 {
		role, os.Args = os.Args[1], os.Args[1:]
	}
	switch role {
	case "vinit":
		vinit.Main()
	case "vconsole":
		console.Main()
	case "vgw":
		gateway.Main()
	case "vdesk":
		desktop.Main()
	case "vsandbox":
		sandbox.Main()
	default:
		fmt.Fprintf(os.Stderr, "unknown role %q\n", role)
		os.Exit(2)
	}
}
