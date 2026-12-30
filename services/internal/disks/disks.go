// Package disks finds VaultOS's partitions on a computer where disk names are not known in
// advance. In the VM every disk has a fixed name; a PC has one disk with everything on it.
package disks

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Auto in device.json means "the disk that this system started from".
const Auto = "auto"

const byName = "part:"

// Layout is one resolved set of devices.
type Layout struct{ Boot, Data, Model string }

// Resolve replaces "auto" and "part:<name>" by device paths. Fixed paths stay as they are.
// Partitions are looked for only on the boot disk: another disk with the same names is ignored.
func Resolve(l Layout) (Layout, error) {
	cmd, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return l, err
	}
	return resolve("/sys/class/block", string(cmd), l)
}

func resolve(sys, cmdline string, l Layout) (Layout, error) {
	if l.Boot != Auto {
		if strings.HasPrefix(l.Data, byName) || strings.HasPrefix(l.Model, byName) {
			return l, fmt.Errorf("partition names need boot_disk %q", Auto)
		}
		return l, nil
	}
	root := ""
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, "dm-mod.waitfor=PARTUUID="); ok {
			root = v
		} else if v, ok := strings.CutPrefix(f, "root=PARTUUID="); ok && root == "" {
			root = v
		}
	}
	if root == "" {
		return l, fmt.Errorf("the kernel command line names no system partition")
	}
	parts, err := filepath.Glob(filepath.Join(sys, "*", "partition"))
	if err != nil {
		return l, err
	}
	disk := ""
	for _, p := range parts {
		if strings.EqualFold(uevent(filepath.Dir(p))["PARTUUID"], root) {
			if disk != "" {
				return l, fmt.Errorf("two partitions have the id %s: remove the other disk", root)
			}
			disk = parent(filepath.Dir(p))
		}
	}
	if disk == "" {
		return l, fmt.Errorf("no partition has the id %s", root)
	}
	l.Boot = "/dev/" + disk
	for _, d := range []*string{&l.Data, &l.Model} {
		name, ok := strings.CutPrefix(*d, byName)
		if !ok {
			continue
		}
		found := ""
		for _, p := range parts {
			dir := filepath.Dir(p)
			if parent(dir) != disk || uevent(dir)["PARTNAME"] != name {
				continue
			}
			if found != "" {
				return l, fmt.Errorf("two partitions are named %s", name)
			}
			found = filepath.Base(dir)
		}
		if found == "" {
			return l, fmt.Errorf("no partition is named %s", name)
		}
		*d = "/dev/" + found
	}
	return l, nil
}

// Partition is the device of partition n: sda2, but nvme0n1p2.
func Partition(disk string, n int) string {
	if c := disk[len(disk)-1]; c >= '0' && c <= '9' {
		return fmt.Sprintf("%sp%d", disk, n)
	}
	return fmt.Sprintf("%s%d", disk, n)
}

// parent is the disk that a partition belongs to: the folder that contains it in sysfs.
func parent(dir string) string {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return ""
	}
	return filepath.Base(filepath.Dir(real))
}

func uevent(dir string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(filepath.Join(dir, "uevent"))
	if err != nil {
		return m
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if k, v, ok := strings.Cut(s.Text(), "="); ok {
			m[k] = v
		}
	}
	return m
}

const testEnv = "VAULTOS_TEST_DISKS"

// ForTest names the real disks for an attack test, as an environment entry. It fails when one of them does not
// exist: a test that cannot open a missing disk would prove nothing.
func ForTest(l Layout) (string, error) {
	for _, d := range []string{l.Boot, l.Data, l.Model} {
		if fi, err := os.Stat(d); err != nil {
			return "", fmt.Errorf("the test needs every disk: %v", err)
		} else if fi.Mode()&os.ModeDevice == 0 {
			return "", fmt.Errorf("the test needs every disk: %s is not one", d)
		}
	}
	return testEnv + "=" + l.Boot + " " + l.Data + " " + l.Model, nil
}

// UnderTest reads what ForTest wrote, inside the test program.
func UnderTest() (Layout, error) {
	f := strings.Fields(os.Getenv(testEnv))
	if len(f) != 3 {
		return Layout{}, fmt.Errorf("the test was not told which disks to try")
	}
	return Layout{f[0], f[1], f[2]}, nil
}
