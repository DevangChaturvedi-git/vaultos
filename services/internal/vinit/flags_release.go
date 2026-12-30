//go:build !dev

package vinit

func devCommand(*pid1, string) (map[string]any, bool) { return nil, false }
