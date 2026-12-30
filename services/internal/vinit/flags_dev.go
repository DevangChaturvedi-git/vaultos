//go:build dev

package vinit

func devCommand(p *pid1, cmd string) (map[string]any, bool) {
	if cmd != "audit-attack" {
		return nil, false
	}
	out, err := p.v.AuditAttack()
	r := errMap(err)
	r["output"] = out
	return r, true
}
