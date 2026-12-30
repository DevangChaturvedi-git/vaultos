//go:build dev

package console

import "fmt"

func devCommand(cmd string) bool {
	if cmd != "audit-attack" {
		return false
	}
	r := call(map[string]any{"cmd": cmd})
	fmt.Print(r["output"])
	if e, ok := r["error"]; ok {
		fmt.Println("result:", e)
	}
	return true
}
