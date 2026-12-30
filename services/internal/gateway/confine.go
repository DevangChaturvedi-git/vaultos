package gateway

import "vaultos/internal/confine"

// Confine limits the gateway to its own data directory and the two sockets it uses.
func Confine() error {
	R := confine.FSReadFile | confine.FSReadDir
	W := confine.FSWriteFile | confine.FSMakeReg | confine.FSRemoveFile | confine.FSTruncate | confine.FSMakeDir | confine.FSRemoveDir
	if err := confine.Landlock([]confine.Rule{
		{GwDir, R | W}, {"/run/llm", R}, {"/run/vault", R}, {"/etc/vaultos", R},
		{"/proc/self", R}, {"/dev/urandom", confine.FSReadFile}, {"/dev/null", confine.FSReadFile | confine.FSWriteFile},
	}); err != nil {
		return err
	}
	return confine.Seccomp()
}
