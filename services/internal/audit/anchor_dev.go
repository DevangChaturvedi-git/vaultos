//go:build dev

package audit

// Anchor lets the development audit attack open a copy against the same saved position.
func (l *Log) Anchor() Anchor { return l.anchor }
