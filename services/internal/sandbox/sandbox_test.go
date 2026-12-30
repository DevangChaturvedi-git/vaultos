package sandbox

import (
	"strings"
	"testing"
)

// Without these limits two hours of questions end with the kernel killing the LLM (found on 2026-12-30).
func TestServerMemoryIsLimited(t *testing.T) {
	a := strings.Join(serverArgs("4", "4096"), " ")
	for _, want := range []string{"--cache-ram 0 ", "--ctx-checkpoints 4 ", "--parallel 1 "} {
		if !strings.Contains(a, want) {
			t.Errorf("%q is missing in %q", want, a)
		}
	}
}
