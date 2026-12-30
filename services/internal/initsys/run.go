package initsys

import (
	"os/exec"
	"sync"

	"golang.org/x/sys/unix"
)

// PID 1 must collect every orphan, but must not collect a program that Run is waiting for:
// that program's result would be lost and a working cryptsetup would look like a failure.
// So orphans are collected only while no Run is in progress.
var running sync.RWMutex

// Run runs a program to its end. Everything in PID 1 that waits for a program uses it.
func Run(c *exec.Cmd) error {
	running.RLock()
	defer running.RUnlock()
	return c.Run()
}

// ReapOne collects one finished child: one of ours by its id, or, when that is safe, any.
// It returns 0 when there is nothing to collect.
func ReapOne(ours []int) (int, unix.WaitStatus) {
	var ws unix.WaitStatus
	for _, pid := range ours {
		if p, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil); err == nil && p > 0 {
			return p, ws
		}
	}
	if !running.TryLock() {
		return 0, ws // the caller tries again shortly
	}
	defer running.Unlock()
	if p, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil); err == nil && p > 0 {
		return p, ws
	}
	return 0, ws
}
