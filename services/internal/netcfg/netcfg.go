// Package netcfg brings up the one network interface with a static address and
// installs the deny-by-default nftables firewall: inbound only TCP 443, outbound
// only replies on connections that were accepted inbound. There is no default
// route, no DNS and no DHCP client, so nothing on the device can reach out.
package netcfg

import (
	"fmt"
	"net"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const TLSPort = 443

func ifUp(name string, addr, mask net.IP) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if addr != nil {
		ifr, _ := unix.NewIfreq(name)
		ifr.SetInet4Addr(addr.To4())
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFADDR, ifr); err != nil {
			return fmt.Errorf("%s address: %w", name, err)
		}
		ifr, _ = unix.NewIfreq(name)
		ifr.SetInet4Addr(mask.To4())
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, ifr); err != nil {
			return fmt.Errorf("%s netmask: %w", name, err)
		}
	}
	ifr, _ := unix.NewIfreq(name)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// Up configures lo and eth0 (address/prefix such as "10.0.2.15/24").
func Up(cidr string) error {
	if err := ifUp("lo", net.IPv4(127, 0, 0, 1), net.IPv4(255, 0, 0, 0)); err != nil {
		return err
	}
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	return ifUp("eth0", ip, net.IP(n.Mask))
}

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}

// Firewall replaces the whole ruleset with VaultOS's deny-by-default policy. New connections
// from outside are accepted only on the TLS port and only while the network API is on.
func Firewall(api bool) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.FlushRuleset()
	t := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "vaultos"})
	drop := nftables.ChainPolicyDrop
	in := c.AddChain(&nftables.Chain{Name: "input", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	out := c.AddChain(&nftables.Chain{Name: "output", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &drop})

	accept := &expr.Verdict{Kind: expr.VerdictAccept}
	lo := func(key expr.MetaKey) []expr.Any {
		return []expr.Any{&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("lo")}, accept}
	}
	established := []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
			Xor:  binaryutil.NativeEndian.PutUint32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
		accept,
	}
	tls := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("eth0")},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(TLSPort)},
		accept,
	}
	c.AddRule(&nftables.Rule{Table: t, Chain: in, Exprs: lo(expr.MetaKeyIIFNAME)})
	if api { // while it is off, connections that are still open are cut too
		c.AddRule(&nftables.Rule{Table: t, Chain: in, Exprs: established})
		c.AddRule(&nftables.Rule{Table: t, Chain: in, Exprs: tls})
	}
	c.AddRule(&nftables.Rule{Table: t, Chain: out, Exprs: lo(expr.MetaKeyOIFNAME)})
	if api {
		c.AddRule(&nftables.Rule{Table: t, Chain: out, Exprs: established})
	}
	return c.Flush()
}

// Rules returns the installed ruleset summary for the status page (read back from the kernel).
func Rules() (string, error) {
	c, err := nftables.New()
	if err != nil {
		return "", err
	}
	chains, err := c.ListChains()
	if err != nil {
		return "", err
	}
	s := ""
	for _, ch := range chains {
		rules, _ := c.GetRules(ch.Table, ch)
		pol := "accept"
		if ch.Policy != nil && *ch.Policy == nftables.ChainPolicyDrop {
			pol = "drop"
		}
		s += fmt.Sprintf("%s/%s policy %s, %d rules; ", ch.Table.Name, ch.Name, pol, len(rules))
	}
	return s, nil
}
