//go:build dev

package vault

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"vaultos/internal/audit"
)

// Development images only: the network API starts on, and the audit log can be attacked in a copy.
const defaultNetworkAPI = true

// AuditAttack changes copies of the audit log in five ways and reports what the real check says.
func (v *Vault) AuditAttack() (string, error) {
	if v.audit == nil {
		return "", fmt.Errorf("unlock first")
	}
	v.audit.Flush()
	orig, err := os.ReadFile(dataDir + "/audit/audit.log")
	if err != nil {
		return "", err
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(orig), "\n")+"\n", "\n")
	lines = lines[:len(lines)-1]
	if len(lines) < 4 {
		return "", fmt.Errorf("the log has only %d records: use the system a little first", len(lines))
	}
	m := len(lines) / 2
	join := func(l []string) []byte { return []byte(strings.Join(l, "")) }
	drop := append(append([]string{}, lines[:m]...), lines[m+1:]...)
	swap := append([]string{}, lines...)
	swap[m], swap[m-1] = swap[m-1], swap[m]
	cases := []struct {
		name string
		data []byte
		bad  bool // must be detected
	}{
		{"unchanged copy", orig, false},
		{fmt.Sprintf("record %d edited", m+1), bytes.Replace(orig, []byte(lines[m]), []byte(strings.Replace(lines[m], `"level":`, `"level":1`, 1)), 1), true},
		{fmt.Sprintf("record %d removed", m+1), join(drop), true},
		{fmt.Sprintf("records %d and %d swapped", m, m+1), join(swap), true},
		{"newest record cut off", join(lines[:len(lines)-1]), true},
	}
	p := "/run/vault/audit-attack.log"
	defer os.Remove(p)
	out := ""
	for _, c := range cases {
		if err := os.WriteFile(p, c.data, 0600); err != nil {
			return out, err
		}
		_, err := audit.Open(p, v.auditKey, v.audit.Anchor())
		verdict := "accepted"
		if err != nil {
			verdict = "detected: " + err.Error()
		}
		if (err != nil) == c.bad {
			out += fmt.Sprintf("  expected    %-28s %s\n", c.name, verdict)
		} else {
			out += fmt.Sprintf("  UNEXPECTED  %-28s %s\n", c.name, verdict)
		}
	}
	return out, nil
}
