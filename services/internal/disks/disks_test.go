package disks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rootA = "5a0e6f10-0a1a-4b5e-9d2a-7a1d0d0d0a01"

// fake makes a sysfs like the kernel's: a class folder of links into the device tree.
func fake(t *testing.T, disks map[string][][2]string) string {
	top := t.TempDir()
	os.MkdirAll(top+"/class", 0755)
	for d, parts := range disks {
		for i, p := range parts {
			n := strings.TrimPrefix(Partition("/dev/"+d, i+1), "/dev/")
			dir := filepath.Join(top, "devices", d, n)
			os.MkdirAll(dir, 0755)
			os.WriteFile(dir+"/partition", nil, 0644)
			os.WriteFile(dir+"/uevent", []byte("DEVNAME="+n+"\nPARTNAME="+p[0]+"\nPARTUUID="+p[1]+"\n"), 0644)
			os.Symlink(dir, filepath.Join(top, "class", n))
		}
	}
	return top + "/class"
}

var ours = [][2]string{{"ESP", "e"}, {"root-a", rootA}, {"root-b", "b"}, {"vaultos-data", "d"}, {"vaultos-model", "m"}}

func TestResolve(t *testing.T) {
	cmd := "console=ttyS0 dm-mod.waitfor=PARTUUID=" + rootA + " vaultos.slot=a"
	pc := Layout{Auto, "part:vaultos-data", "part:vaultos-model"}
	evil := [][2]string{{"vaultos-data", "x"}, {"vaultos-model", "y"}}
	for name, c := range map[string]struct {
		disks map[string][][2]string
		in    Layout
		cmd   string
		want  Layout
		bad   bool
	}{
		"VM, fixed names":           {nil, Layout{"/dev/vda", "/dev/vdb", "/dev/vdc"}, "", Layout{"/dev/vda", "/dev/vdb", "/dev/vdc"}, false},
		"SATA":                      {map[string][][2]string{"sda": ours}, pc, cmd, Layout{"/dev/sda", "/dev/sda4", "/dev/sda5"}, false},
		"NVMe":                      {map[string][][2]string{"nvme0n1": ours}, pc, cmd, Layout{"/dev/nvme0n1", "/dev/nvme0n1p4", "/dev/nvme0n1p5"}, false},
		"other disk with our names": {map[string][][2]string{"sda": evil, "sdb": ours}, pc, cmd, Layout{"/dev/sdb", "/dev/sdb4", "/dev/sdb5"}, false},
		"two copies of our disk":    {map[string][][2]string{"sda": ours, "sdb": ours}, pc, cmd, Layout{}, true},
		"names twice on our disk":   {map[string][][2]string{"sda": append(append([][2]string{}, ours...), evil...)}, pc, cmd, Layout{}, true},
		"data partition is missing": {map[string][][2]string{"sda": ours[:3]}, pc, cmd, Layout{}, true},
		"no system partition named": {map[string][][2]string{"sda": ours}, pc, "console=ttyS0", Layout{}, true},
		"names without a boot disk": {nil, Layout{"/dev/vda", "part:x", "/dev/vdc"}, cmd, Layout{}, true},
	} {
		got, err := resolve(fake(t, c.disks), c.cmd, c.in)
		if (err != nil) != c.bad || !c.bad && got != c.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestDisksForTheAttackTests(t *testing.T) {
	if _, err := UnderTest(); err == nil {
		t.Error("without names the test must not run")
	}
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0644)
	for _, bad := range []string{"/dev/no-such-disk", file} {
		if _, err := ForTest(Layout{"/dev/null", bad, "/dev/null"}); err == nil {
			t.Errorf("%s was accepted as a disk", bad)
		}
	}
	want := Layout{"/dev/null", "/dev/zero", "/dev/null"}
	e, err := ForTest(want)
	if err != nil {
		t.Fatal(err)
	}
	k, v, _ := strings.Cut(e, "=")
	t.Setenv(k, v)
	if got, err := UnderTest(); err != nil || got != want {
		t.Errorf("%+v %v", got, err)
	}
}
