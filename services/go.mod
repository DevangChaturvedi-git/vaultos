module vaultos

go 1.26.0

replace (
	c2sp.org/CCTV/age => ../third_party/stub-c2sp_org_CCTV_age
	filippo.io/age => ../third_party/age
	filippo.io/edwards25519 => ../third_party/edwards25519
	filippo.io/hpke => ../third_party/hpke
	filippo.io/nistec => ../third_party/nistec
	github.com/elastic/go-seccomp-bpf => ../third_party/go-seccomp-bpf
	github.com/elastic/go-ucfg => ../third_party/stub-github_com_elastic_go-ucfg
	github.com/google/go-cmp => ../third_party/stub-github_com_google_go-cmp
	github.com/google/go-tpm => ../third_party/go-tpm
	github.com/google/go-tpm-tools => ../third_party/stub-github_com_google_go-tpm-tools
	github.com/google/nftables => ../third_party/nftables
	github.com/josharian/native => ../third_party/native
	github.com/mdlayher/netlink => ../third_party/netlink
	github.com/mdlayher/socket => ../third_party/socket
	github.com/rogpeppe/go-internal => ../third_party/stub-github_com_rogpeppe_go-internal
	github.com/stretchr/testify => ../third_party/stub-github_com_stretchr_testify
	github.com/vishvananda/netlink => ../third_party/stub-github_com_vishvananda_netlink
	github.com/vishvananda/netns => ../third_party/stub-github_com_vishvananda_netns
	golang.org/x/crypto => ../third_party/crypto
	golang.org/x/net => ../third_party/net
	golang.org/x/sync => ../third_party/sync
	golang.org/x/sys => ../third_party/sys
	golang.org/x/term => ../third_party/term
	golang.org/x/text => ../third_party/stub-golang_org_x_text
)

require (
	filippo.io/age v0.0.0-00010101000000-000000000000
	github.com/elastic/go-seccomp-bpf v0.0.0-00010101000000-000000000000
	github.com/google/go-tpm v0.0.0-00010101000000-000000000000
	github.com/google/nftables v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.61.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/mdlayher/netlink v1.7.3-0.20250113171957-fbb4dce95f42 // indirect
	github.com/mdlayher/socket v0.6.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
)
