"""Keeps the result of each outside attack and signs it, so that Attack Lab can show it inside VaultOS.

File: {"payload": "<JSON text>", "signature": "<base64 Ed25519>"}. The signature covers b"vaultos-attack-result\\0"
followed by the payload's bytes. The key is made on first use and stays on this Mac: ~/.vaultos-dev/keys/results.key.
A signature proves which key made the file. It does not prove that the attack was run honestly.
"""
import base64, json, os, re, subprocess, tempfile
from datetime import datetime, timezone
from pathlib import Path

import vm

KEY = Path.home() / ".vaultos-dev/keys/results.key"
PREFIX = b"vaultos-attack-result\0"


def openssl(*args):
    """macOS's own openssl has no Ed25519 signing, so Homebrew's is needed."""
    for p in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"):
        if os.path.exists(p):
            return subprocess.run([p, *args], check=True, capture_output=True).stdout
    raise vm.Problem("results cannot be signed: install OpenSSL with `brew install openssl@3`")


def public_key():
    if not KEY.exists():
        KEY.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        old = os.umask(0o077)
        try:
            openssl("genpkey", "-algorithm", "ed25519", "-out", str(KEY))
        finally:
            os.umask(old)
    return openssl("pkey", "-in", str(KEY), "-pubout").decode()


def save(number, title, result, evidence, log):
    """Writes one signed file. The release is read from this run's own console output."""
    seen = re.findall(r"VaultOS (\S+) - state:", log)
    body = json.dumps({"number": number, "title": title, "result": result, "release": seen[-1] if seen else "unknown",
                       "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "evidence": [e[:300] for e in evidence[:40]]}, ensure_ascii=False)
    public_key()
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "m").write_bytes(PREFIX + body.encode())
        sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f"{t}/m")
    out = vm.HOME / "results"
    out.mkdir(exist_ok=True, mode=0o700)
    path = out / f"attack-{number}.json"
    path.write_text(json.dumps({"payload": body, "signature": base64.b64encode(sig).decode()}) + "\n")
    return path


def verify(path, pub):
    """The same check that the gateway must do. Returns the payload, or None."""
    f = json.loads(Path(path).read_text())
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "m").write_bytes(PREFIX + f["payload"].encode())
        (t / "s").write_bytes(base64.b64decode(f["signature"]))
        (t / "p").write_text(pub)
        try:
            openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(t / "p"), "-in", str(t / "m"), "-sigfile", str(t / "s"))
        except subprocess.CalledProcessError:
            return None
    return json.loads(f["payload"])
