//go:build !dev

package console

func devCommand(string) bool { return false }
