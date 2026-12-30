// Package console is the limited local admin console. It offers a fixed set of
// commands and talks to PID 1 over a root-only socket. It never starts a shell
// and has no way to run arbitrary programs. PINs are typed here, never sent over
// the network.
package console

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"
	"vaultos/internal/config"
)

var in = bufio.NewReader(os.Stdin)

func call(req map[string]any) map[string]any {
	c, err := net.DialTimeout("unix", "/run/vault/console.sock", 5*time.Second)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer c.Close()
	json.NewEncoder(c).Encode(req)
	var rsp map[string]any
	if err := json.NewDecoder(c).Decode(&rsp); err != nil {
		return map[string]any{"error": err.Error()}
	}
	return rsp
}

func line(prompt string) string {
	fmt.Print(prompt)
	s, _ := in.ReadString('\n')
	return strings.TrimSpace(s)
}

func secret(prompt string) string {
	fmt.Print(prompt)
	if term.IsTerminal(0) {
		b, _ := term.ReadPassword(0)
		fmt.Println()
		return strings.TrimSpace(string(b))
	}
	s, _ := in.ReadString('\n')
	return strings.TrimSpace(s)
}

func result(r map[string]any, ok string) {
	if e, has := r["error"]; has {
		fmt.Printf("error: %v\n", e)
		return
	}
	fmt.Println(ok)
}

func state() (string, map[string]any) {
	r := call(map[string]any{"cmd": "state"})
	s, _ := r["state"].(string)
	return s, r
}

func banner() {
	s, r := state()
	fmt.Printf("\n%s %s - state: %s\n", config.OSName, config.Version, strings.ToUpper(s))
	if reason, _ := r["reason"].(string); reason != "" {
		fmt.Printf("reason: %s\n", reason)
	}
	switch s {
	case "setup":
		fmt.Println("This device is not set up. Type 'setup'.")
	case "wiped":
		fmt.Println("The keys on this device were destroyed. Type 'setup' to start again, then restore the model from the recovery copy.")
	case "locked":
		fmt.Println("Type 'unlock' and enter the PIN.")
	case "lockdown":
		fmt.Println("LOCKDOWN after a security event. Review the reason, then type 'unlock'.")
	case "running":
		fmt.Println("Unlocked. The model is served on the TLS port.")
	}
}

func status() {
	r := call(map[string]any{"cmd": "status"})
	if e, ok := r["error"]; ok {
		fmt.Println("error:", e)
		return
	}
	keys := []string{}
	for k := range r {
		if k != "checks" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-14s %v\n", k, r[k])
	}
	if cs, ok := r["checks"].([]any); ok {
		for _, c := range cs {
			m := c.(map[string]any)
			mark := "FAIL"
			if m["ok"] == true {
				mark = " ok "
			}
			fmt.Printf("  [%s] %-26s %v\n", mark, m["name"], m["detail"])
		}
	}
}

const help = `commands:
  status     real security and system state
  setup      first-time setup: choose the PIN and the admin account
  unlock     enter the PIN to unlock the data volume and start the model
  unlock-user  clear a locked or disabled web account (after too many wrong passwords)
  keys       show the device's model-encryption key and the TLS certificate fingerprint
  tpm-test   seal and unseal a throwaway secret with the TPM (before unlock)
  sandbox-test  run a "compromised model" inside the real LLM sandbox and show what it can reach
  app-test   run a "hacked app" inside every desktop app's sandbox and show what it can reach
  gateway-test  run a "hacked gateway" inside its own limits and show what it can reach
  network-api on|off   let other computers use the LLM over TLS (off by default)
  change-pin  unlock with the old PIN and set a new one (right after a start)
  wipe       destroy this device's keys (asks for the PIN and a confirmation phrase)
  reboot     restart
  poweroff   switch off
`

// Main runs the console loop.
func Main() {
	banner()
	for {
		cmd := line(fmt.Sprintf("\n%s> ", config.OSID))
		switch cmd {
		case "":
		case "help":
			fmt.Print(help)
		case "status":
			status()
		case "keys":
			_, r := state()
			fmt.Printf("  model recipient  %v\n  TLS sha256       %v\n", r["recipient"], r["tls_sha256"])
		case "setup":
			pin := secret("new PIN (6-32 characters): ")
			if secret("repeat PIN: ") != pin {
				fmt.Println("PINs differ")
				continue
			}
			user := line("admin user name: ")
			pw := secret("admin password (12+ characters): ")
			if secret("repeat password: ") != pw {
				fmt.Println("passwords differ")
				continue
			}
			fmt.Println("setting up: sealing the device key in the TPM and encrypting the data volume ...")
			result(call(map[string]any{"cmd": "setup", "pin": pin, "user": user, "password": pw}), "setup complete")
			banner()
		case "unlock":
			s, _ := state()
			ack := false
			if s == "lockdown" {
				ack = line("type 'reviewed' to confirm you checked the reason: ") == "reviewed"
			}
			pin := secret("PIN: ")
			fmt.Println("unlocking ...")
			result(call(map[string]any{"cmd": "unlock", "pin": pin, "ack": ack}), "unlocked")
			banner()
		case "network-api on", "network-api off":
			r := call(map[string]any{"cmd": "network-api", "enabled": strings.HasSuffix(cmd, " on")})
			result(r, fmt.Sprintf("network API enabled: %v", r["enabled"]))
		case "change-pin":
			s, _ := state()
			ack := s == "lockdown" && line("type 'reviewed' to confirm you checked the reason: ") == "reviewed"
			pin := secret("PIN: ")
			n := secret("new PIN (6-32 characters): ")
			if secret("repeat PIN: ") != n {
				fmt.Println("PINs differ")
				continue
			}
			result(call(map[string]any{"cmd": "unlock", "pin": pin, "new_pin": n, "ack": ack}), "unlocked with the new PIN set")
			banner()
		case "wipe":
			_, r := state()
			fmt.Printf("This destroys the keys. The model can then only be restored from the offline recovery copy.\n")
			phrase := line(fmt.Sprintf("type 'DESTROY %v' to continue: ", r["data_device"]))
			pin := secret("PIN: ")
			result(call(map[string]any{"cmd": "wipe", "pin": pin, "phrase": phrase}), "keys destroyed")
			banner()
		case "unlock-user":
			name := line("user name to unlock: ")
			result(call(map[string]any{"cmd": "unlock-user", "user": name}), "account unlocked; the gateway was restarted")
		case "tpm-test":
			pin := secret("test PIN: ")
			fmt.Print(call(map[string]any{"cmd": cmd, "pin": pin})["output"])
		case "sandbox-test", "app-test", "gateway-test":
			r := call(map[string]any{"cmd": cmd})
			fmt.Print(r["output"])
			if e, ok := r["error"]; ok {
				fmt.Println("result:", e)
			}
		case "reboot", "poweroff":
			result(call(map[string]any{"cmd": cmd}), cmd+"ing")
		default:
			if !devCommand(cmd) {
				fmt.Println("unknown command; type 'help'")
			}
		}
	}
}
