// vault-tool is the owner's offline tool. It runs on the owner's computer, never on
// the device and never on the build machine. It holds or uses the offline keys.
//
//	vault-tool keygen <secrets-dir>                          make all owner keys and test secrets
//	vault-tool approve <secrets-dir> <version> <identity>    sign a release approval (JSON to stdout)
//	vault-tool keygen-model <secrets-dir>        add the model-signing key to an existing secrets folder
//	vault-tool encrypt-model <in.gguf> <out.vmodel> <device-recipient> <secrets-dir>
//	vault-tool verify-model <in.vmodel> <secrets-dir>        decrypt with the recovery key and print SHA-256
//	vault-tool rewrap <in.vmodel> <out.vmodel> <new-device-recipient> <secrets-dir>   restore after a wipe
//	vault-tool bundle <secrets-dir> <release-dir> <out.bundle>   make a signed A/B update bundle
//	vault-tool sign-wipe <secrets-dir> <device-recipient> <nonce>   sign a level-3 wipe order
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"vaultos/internal/tpmkeys"
	"vaultos/internal/vmodel"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

func write(dir, name string, data []byte, mode os.FileMode) {
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err == nil {
		die("refusing to overwrite %s", p)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		die("%v", err)
	}
}

func pemBytes(t string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: t, Bytes: b}) }

func randDigits(n int) string {
	s := ""
	for len(s) < n {
		v, _ := rand.Int(rand.Reader, big.NewInt(10))
		s += v.String()
	}
	return s
}

func randPassword() string {
	const a = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	for i := range b {
		v, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		b[i] = a[v.Int64()]
	}
	return string(b)
}

func sbCert(dir, name string, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		die("%v", err)
	}
	sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: "VaultOS " + name, Organization: []string{"VaultOS owner"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: name != "db",
	}
	if name == "db" {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	if parent == nil {
		parent, parentKey = tpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, parentKey)
	if err != nil {
		die("%v", err)
	}
	write(dir, name+".crt", pemBytes("CERTIFICATE", der), 0644)
	write(dir, name+".key", pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), 0600)
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func keygen(dir string) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		die("%v", err)
	}
	os.Chmod(dir, 0700)
	pk, pkk := sbCert(dir, "PK", nil, nil)
	kek, kekk := sbCert(dir, "KEK", pk, pkk)
	sbCert(dir, "db", kek, kekk)

	rk, _ := tpmkeys.GenerateReleaseKey()
	der, _ := x509.MarshalPKCS8PrivateKey(rk)
	write(dir, "release.key", pemBytes("PRIVATE KEY", der), 0600)
	pd, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	write(dir, "release.pub", pemBytes("PUBLIC KEY", pd), 0644)

	tp, tk, _ := ed25519.GenerateKey(rand.Reader)
	td, _ := x509.MarshalPKCS8PrivateKey(tk)
	write(dir, "tamper-order.key", pemBytes("PRIVATE KEY", td), 0600)
	tpd, _ := x509.MarshalPKIXPublicKey(tp)
	write(dir, "tamper-order.pub", pemBytes("PUBLIC KEY", tpd), 0644)

	modelKeygen(dir)

	id, _ := age.GenerateX25519Identity()
	write(dir, "recovery.agekey", []byte(id.String()+"\n"), 0600)
	write(dir, "recovery.agepub", []byte(id.Recipient().String()+"\n"), 0644)

	write(dir, "test-pin.txt", []byte(randDigits(8)+"\n"), 0600)
	write(dir, "admin-password.txt", []byte(randPassword()+"\n"), 0600)
	write(dir, "user-password.txt", []byte(randPassword()+"\n"), 0600)
	fmt.Println("keys written to", dir)
}

// modelKeygen makes the offline key that signs models (also for a secrets folder made before it existed).
func modelKeygen(dir string) {
	mp, mk, _ := ed25519.GenerateKey(rand.Reader)
	kd, _ := x509.MarshalPKCS8PrivateKey(mk)
	write(dir, "model.key", pemBytes("PRIVATE KEY", kd), 0600)
	pd, _ := x509.MarshalPKIXPublicKey(mp)
	write(dir, "model.pub", pemBytes("PUBLIC KEY", pd), 0644)
}

func modelKey(dir string) ed25519.PrivateKey {
	k, err := x509.ParsePKCS8PrivateKey(readPEM(filepath.Join(dir, "model.key")))
	if err != nil {
		die("%v", err)
	}
	return k.(ed25519.PrivateKey)
}

func modelPub(dir string) ed25519.PublicKey { return modelKey(dir).Public().(ed25519.PublicKey) }

func readPEM(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		die("%s: not PEM", p)
	}
	return blk.Bytes
}

func releaseKey(dir string) *ecdsa.PrivateKey {
	k, err := x509.ParsePKCS8PrivateKey(readPEM(filepath.Join(dir, "release.key")))
	if err != nil {
		die("%v", err)
	}
	return k.(*ecdsa.PrivateKey)
}

func readLine(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	return strings.TrimSpace(string(b))
}

func main() {
	if len(os.Args) < 2 {
		die("usage: see source header")
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2])
	case "keygen-model":
		modelKeygen(os.Args[2])
		fmt.Println("model.key and model.pub written to", os.Args[2])
	case "approve":
		v, err := strconv.ParseUint(os.Args[3], 10, 64)
		if err != nil {
			die("version: %v", err)
		}
		ap, err := tpmkeys.SignApproval(releaseKey(os.Args[2]), v, tpmkeys.PredictExtend([]byte(os.Args[4])))
		if err != nil {
			die("%v", err)
		}
		json.NewEncoder(os.Stdout).Encode(ap)
	case "encrypt-model":
		in, err := os.Open(os.Args[2])
		if err != nil {
			die("%v", err)
		}
		out, err := os.OpenFile(os.Args[3], os.O_CREATE|os.O_EXCL|os.O_RDWR, 0644)
		if err != nil {
			die("%v", err)
		}
		dev, err := age.ParseX25519Recipient(os.Args[4])
		if err != nil {
			die("device recipient: %v", err)
		}
		rec, err := age.ParseX25519Recipient(readLine(filepath.Join(os.Args[5], "recovery.agepub")))
		if err != nil {
			die("%v", err)
		}
		n, err := vmodel.Encrypt(in, out, modelKey(os.Args[5]), dev, rec)
		if err != nil {
			die("%v", err)
		}
		out.Close()
		fmt.Printf("encrypted %s -> %s (%d bytes of ciphertext)\n", os.Args[2], os.Args[3], n)
	case "verify-model":
		id, err := age.ParseX25519Identity(readLine(filepath.Join(os.Args[3], "recovery.agekey")))
		if err != nil {
			die("%v", err)
		}
		h := sha256.New()
		n, err := vmodel.Decrypt(os.Args[2], h, id, modelPub(os.Args[3]))
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("%s  (%d bytes decrypted with the recovery key)\n", hex.EncodeToString(h.Sum(nil)), n)
	case "rewrap":
		id, err := age.ParseX25519Identity(readLine(filepath.Join(os.Args[5], "recovery.agekey")))
		if err != nil {
			die("%v", err)
		}
		dev, err := age.ParseX25519Recipient(os.Args[4])
		if err != nil {
			die("device recipient: %v", err)
		}
		rec := id.Recipient()
		out, err := os.OpenFile(os.Args[3], os.O_CREATE|os.O_EXCL|os.O_RDWR, 0644)
		if err != nil {
			die("%v", err)
		}
		// Plaintext only flows through a pipe in memory; it is never written to disk.
		pr, pw := io.Pipe()
		signer := modelKey(os.Args[5])
		go func() {
			_, err := vmodel.Decrypt(os.Args[2], pw, id, signer.Public().(ed25519.PublicKey))
			pw.CloseWithError(err)
		}()
		n, err := vmodel.Encrypt(pr, out, signer, dev, rec)
		if err != nil {
			os.Remove(os.Args[3])
			die("%v", err)
		}
		out.Close()
		fmt.Printf("re-encrypted to the new device key (%d bytes)\n", n)
	case "bundle":
		makeBundle(os.Args[2], os.Args[3], os.Args[4])
	case "sign-wipe":
		k, err := x509.ParsePKCS8PrivateKey(readPEM(filepath.Join(os.Args[2], "tamper-order.key")))
		if err != nil {
			die("%v", err)
		}
		sig := ed25519.Sign(k.(ed25519.PrivateKey), []byte("vaultos-wipe-order\x00"+os.Args[3]+"\x00"+os.Args[4]))
		fmt.Println(base64.StdEncoding.EncodeToString(sig))
	default:
		die("unknown command %q", os.Args[1])
	}
}

func fileSum(p string) (string, int64) {
	f, err := os.Open(p)
	if err != nil {
		die("%v", err)
	}
	defer f.Close()
	h := sha256.New()
	n, _ := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n
}

// makeBundle writes the signed update bundle read by internal/update.
func makeBundle(secrets, dir, out string) {
	var rel struct {
		OS          string `json:"os"`
		Version     string `json:"version"`
		VersionCode uint64 `json:"version_code"`
		Arch        string `json:"arch"`
		RootHash    string `json:"root_hash"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		die("%v", err)
	}
	json.Unmarshal(b, &rel)
	if rel.Arch != "arm64" && rel.Arch != "x86_64" {
		die("release.json does not name the processor (arm64 or x86_64)")
	}
	m := map[string]any{"os": rel.OS, "version": rel.Version, "version_code": rel.VersionCode, "root_hash": rel.RootHash, "arch": rel.Arch,
		"kernel_sha256": map[string]string{}, "kernel_size": map[string]int64{}}
	files := []string{"a.efi", "b.efi", "root.img", "approval.json"}
	for _, s := range []string{"a", "b"} {
		h, n := fileSum(filepath.Join(dir, s+".efi"))
		m["kernel_sha256"].(map[string]string)[s] = h
		m["kernel_size"].(map[string]int64)[s] = n
	}
	m["rootfs_sha256"], m["rootfs_size"] = fileSum(filepath.Join(dir, "root.img"))
	m["approval_sha256"], m["approval_size"] = fileSum(filepath.Join(dir, "approval.json"))
	mb, _ := json.Marshal(m)
	h := sha256.Sum256(mb)
	sig, err := ecdsa.SignASN1(rand.Reader, releaseKey(secrets), h[:])
	if err != nil {
		die("%v", err)
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		die("%v", err)
	}
	f.Write([]byte("VAULTUPD"))
	binary.Write(f, binary.BigEndian, uint32(len(mb)))
	f.Write(mb)
	binary.Write(f, binary.BigEndian, uint32(len(sig)))
	f.Write(sig)
	for _, n := range files {
		in, err := os.Open(filepath.Join(dir, n))
		if err != nil {
			die("%v", err)
		}
		io.Copy(f, in)
		in.Close()
	}
	f.Close()
	fmt.Printf("bundle %s: release %d, signed manifest %d bytes\n", out, rel.VersionCode, len(mb))
}
