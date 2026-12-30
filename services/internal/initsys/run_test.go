package initsys

import (
	"os/exec"
	"sync"
	"testing"
	"time"
)

// Before the fix, a wildcard wait stole results and Run failed with "no child processes".
func TestReaperNeverStealsResults(t *testing.T) {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				ReapOne(nil)
			}
		}
	}()
	var runs sync.WaitGroup
	for i := 0; i < 8; i++ {
		runs.Add(1)
		go func() {
			defer runs.Done()
			for j := 0; j < 40; j++ {
				if err := Run(exec.Command("/bin/true")); err != nil {
					t.Errorf("result lost: %v", err)
					return
				}
			}
		}()
	}
	runs.Wait()
	// children nobody waits for are still collected
	c := exec.Command("/bin/true")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	if err := c.Wait(); err == nil {
		t.Fatal("an unwaited child was not collected")
	}
}
