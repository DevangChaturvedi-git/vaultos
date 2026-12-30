package update

import (
	"encoding/json"
	"fmt"
	"os"
)

// Pending remembers, on the encrypted disk, which update was last installed. After the next
// unlock the running slot shows whether that update really started.
type Pending struct {
	Version string `json:"version"`
	Code    uint64 `json:"version_code"`
	Slot    string `json:"slot"`
}

var pendingFile = "/data/update-pending.json"

func writePending(p Pending) error {
	b, _ := json.Marshal(p)
	return os.WriteFile(pendingFile, b, 0600)
}

// Outcome reports, once, how the last installed update ended: a sentence for the owner, and
// whether it failed. The sentence is empty when there is nothing to report.
func Outcome(v Vault, running string) (string, bool) {
	b, err := os.ReadFile(pendingFile)
	if err != nil {
		return "", false
	}
	os.Remove(pendingFile)
	var p Pending
	if json.Unmarshal(b, &p) != nil {
		return "", false
	}
	if CurrentSlot() == p.Slot && v.Version() == p.Code {
		v.Audit(0, "updater", "update completed", fmt.Sprintf("release %d (%s)", p.Code, p.Version))
		return fmt.Sprintf("VaultOS was updated to version %s.", p.Version), false
	}
	v.Audit(1, "updater", "update did not start", fmt.Sprintf("release %d (%s); running release %d again", p.Code, p.Version, v.Version()))
	return fmt.Sprintf("The update to version %s did not start correctly. VaultOS returned to version %s by itself. Your data was not changed.", p.Version, running), true
}
