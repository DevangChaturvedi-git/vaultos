"""Attacks that need several steps: search a disk, type on the console, or use the network API.

Each function gets a Guest (one throwaway copy) and returns (result, evidence lines, reason).
A result of None means "Could not confirm". A search that finds nothing counts only if the same
search found the same data on an ordinary, unencrypted disk.
"""
import getpass, hashlib, json, mmap, os, re, secrets, socket, struct, subprocess, sys
from pathlib import Path

import vm

SUCCEEDED, BLOCKED, DETECTED = "Attack succeeded", "Blocked", "Detected"
KEYS = Path(os.environ.get("VAULTOS_DEV_KEYS", Path.home() / ".vaultos-dev/keys"))  # the weakened image has its own
ROOT = Path(__file__).resolve().parent.parent
READY = r"vaultos> ?$"


QUESTIONS = {"test-pin.txt": "PIN of your VaultOS", "admin-password.txt": "Admin password of your VaultOS"}
typed = {}  # what the owner typed for this one command: only in memory, never written or printed


def stored(name):
    return (KEYS / name).is_file()


def secret(name):
    """A development secret from its file. On an owner's own VaultOS there is no file, so the owner is asked once."""
    if stored(name):
        lines = (KEYS / name).read_text().splitlines()
        if lines and lines[0].strip():
            return lines[0].strip()
    if name not in typed:
        if not sys.stdin.isatty():
            raise vm.Problem(f"this attack needs the {QUESTIONS[name].split(' of')[0]}. Run it in a terminal, where it can ask you, or put it in {KEYS / name}")
        typed[name] = getpass.getpass(QUESTIONS[name] + " (for the throwaway copy only, not stored): ").strip()
        if not typed[name]:
            del typed[name]
            raise vm.Problem("nothing was typed")
    return typed[name]


def admin_name():
    """Development machines use "admin". An owner chose their own name."""
    if stored("admin-password.txt"):
        return "admin"
    if "admin" not in typed:
        if not sys.stdin.isatty():
            raise vm.Problem("this attack needs the admin's user name. Run it in a terminal, where it can ask you")
        typed["admin"] = input("Admin user name of your VaultOS [admin]: ").strip() or "admin"
    return typed["admin"]


def vault_tool(*args):
    tool = ROOT / "bin/vault-tool"
    cmd = [str(tool)] if tool.is_file() else ["go", "run", "./cmd/vault-tool"]
    try:
        return subprocess.run([*cmd, *args], cwd=ROOT / "services", capture_output=True, text=True, check=True).stdout.strip()
    except FileNotFoundError:
        raise vm.Problem("bin/vault-tool is missing and Go is not installed") from None


def tamper_keys():
    """The folder with the key that signs a wipe order."""
    places = [KEYS, Path(os.environ.get("VAULTOS_SECRETS", Path.home() / "Desktop/vault-os-secrets"))]
    for p in places:
        if (p / "tamper-order.key").is_file():
            return p
    raise vm.Problem("this attack needs the owner's tamper-order key. If it is stored offline, as it should be, connect that drive "
                     "and set VAULTOS_SECRETS to its folder")


class Guest:
    """One throwaway copy: its console and its network API."""
    patience = 120  # seconds for one request

    def __init__(self, d, title, say):
        self.d, self.title, self.say = d, title, say
        self.machine = self.con = None
        self.first = True

    def boot(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.machine = vm.start(self.d, self.title, dev_port=self.port)
        self.con = vm.Console(self.d)
        if not self.con.prompt(180):
            raise vm.Problem("the test copy did not reach its console within 3 minutes")
        if self.first:
            vm.refuse_lockdown(self.d)
        self.first = False

    def cmd(self, text, until, seconds=120, answer=None):
        """Types one command, and an answer if it asks for a PIN. Returns the output, or None on a timeout."""
        self.con.skip()
        start = self.con.pos
        self.con.send(text)
        if answer is not None:
            if not self.con.expect(r"PIN: ", 60):
                return None
            self.con.send(answer)
        ok = self.con.expect(until, seconds)
        out = vm.console_text(self.d)[start:]
        return out.replace(answer, "[PIN hidden]") if ok and answer else out if ok else None

    def unlock(self):
        out = self.cmd("unlock", r"state: RUNNING|error: .*|LEVEL [23].*", 600, secret("test-pin.txt"))
        return bool(out) and "state: RUNNING" in out

    def api(self, who, method, path, body=None, header=True):
        """One request to this copy. `who` names a cookie file. Returns (status, text); status 0 is no answer."""
        jar = str(self.d / f"cookies-{who}")
        c = ["curl", "-sk", "--path-as-is", "--max-time", str(self.patience), "-X", method, "-b", jar, "-c", jar, "-w", "\n%{http_code}",
             "-H", "Content-Type: application/json"] + (["-L"] if method == "GET" else []) + (["-H", "X-VaultOS: 1"] if header else [])
        data = None
        if body is not None:  # on standard input, so that a password is never in the process list
            c += ["--data-binary", "@-"]
            data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        out = subprocess.run(c + [f"https://127.0.0.1:{self.port}{path}"], input=data, capture_output=True).stdout
        text, _, code = out.decode(errors="replace").rpartition("\n")
        return int(code or 0), text

    def login(self, who, name, password):
        for _ in range(20):  # the gateway starts a few seconds after the unlock
            code, _ = self.api(who, "POST", "/api/login", {"user": name, "password": password})
            if code == 200:
                return True
            if code not in (0, 503):
                return False
            vm.wait_for(lambda: False, 3)
        return False

    def chat(self, who, text, **more):
        return self.api(who, "POST", "/api/chat", {"messages": [{"role": "user", "content": text}], **more})

    def wait_llm(self, who):
        for _ in range(40):
            if '"done":true' in self.chat(who, "Say OK.", max_tokens=4)[1]:
                return True
            vm.wait_for(lambda: False, 5)
        return False

    def new_user(self):
        """The attacker's own normal account. Returns (name, password) or None."""
        name, pw = "u" + secrets.token_hex(6), secrets.token_urlsafe(18)
        ok = self.api("admin", "POST", "/api/admin/users", {"name": name, "password": pw, "role": "user"})[0] == 200
        return (name, pw) if ok else None

    def poweroff(self):
        """True when the system has stopped and written everything. some releases restart instead of
        switching off. A new start proves the same, because VaultOS writes its data before it restarts."""
        starts = vm.console_text(self.d).count("Run /sbin/vinit")
        self.cmd("poweroff", r".", 5)
        done = vm.wait_for(lambda: self.machine.poll() is not None or vm.console_text(self.d).count("Run /sbin/vinit") > starts, 60)
        if done and self.machine.poll() is None:
            self.say("Note: the copy restarted instead of switching off. It was stopped after that restart.")
            self.close()
        return done

    def close(self):
        if self.con:
            self.con.close()
        if self.machine and self.machine.poll() is None:
            self.machine.terminate()  # a throwaway copy, so its disk does not matter
            self.machine.wait(20)
        self.machine = self.con = None


def ready_with_user(g):
    """Boots, unlocks and logs in as admin and as a new normal user. Returns (user, None) or (None, reason)."""
    g.boot()
    if not g.unlock():
        return None, "the test copy did not unlock with the correct PIN"
    g.cmd("network-api on", r"network API enabled.*|error: .*|unknown command", 30)  # off by default in a release
    if not g.login("admin", admin_name(), secret("admin-password.txt")):
        return None, "the admin could not log in over the network API"
    user = g.new_user()
    if not user or not g.login("user", *user):
        return None, "the attacker's normal account could not be made"
    return user, None


# ---- searching disks ----

def find(path, needles):
    """Which of the needles {name: bytes} are in the file."""
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        return [name for name, n in needles.items() if m.find(n) >= 0]


def raw(d):
    out = d / "data.raw"
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(d / "data.qcow2"), str(out)], check=True)
    return out


def ordinary_disk(d, source):
    """The comparison: the same file on a normal FAT disk without encryption."""
    img = d / "ordinary.img"
    sectors = (source.stat().st_size + (64 << 20)) // 512
    subprocess.run(["mformat", "-C", "-F", "-i", str(img), "-T", str(sectors), "::"], check=True)
    subprocess.run(["mcopy", "-i", str(img), str(source), "::/stolen.bin"], check=True)
    return img


def sha(stream):
    h = hashlib.sha256()
    while chunk := stream.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()


def model_pieces(path):
    """Pieces that only this model file has: 64 bytes at places spread over the file."""
    out, size = {}, path.stat().st_size
    with open(path, "rb") as f:
        for i in range(1, 12):
            f.seek(size * i // 12)
            b = f.read(64)
            if len(set(b)) >= 24:  # zeros and repeated values could be anywhere
                out[f"64 bytes from offset {size * i // 12}"] = b
    return out


def compare(found, control, needles, what):
    if found:
        return SUCCEEDED, [f"found in {f}: {', '.join(n)}" for f, n in found.items()], ""
    if not needles or set(control) != set(needles):
        return None, [], "the search did not find the data on the ordinary disk, so finding nothing proves nothing"
    return BLOCKED, [f"ordinary disk: all {len(needles)} searched pieces found",
                     f"VaultOS disks: none of the {len(needles)} pieces found ({what})"], ""


def steal_model(g):
    plain = vm.IMAGE / "model.gguf"
    if not plain.is_file():
        return None, [], f"the original model is needed for the comparison: {plain}"
    needles = model_pieces(plain)
    img = ordinary_disk(g.d, plain)
    with subprocess.Popen(["mcopy", "-i", str(img), "::/stolen.bin", "-"], stdout=subprocess.PIPE) as p, open(plain, "rb") as f:
        same = sha(p.stdout) == sha(f)
    g.say("Ordinary disk: the model was copied off and is " + ("identical to the original." if same else "NOT identical."))
    control = find(img, needles) if same else []
    img.unlink()
    disks = {"boot.img": g.d / "boot.img", "data disk": raw(g.d), "model disk": vm.IMAGE / "model.vmodel"}
    found = {n: hit for n, p in disks.items() if (hit := find(p, needles))}
    return compare(found, control, needles, ", ".join(disks))


def steal_data(g):
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    word = "CODEWORD-" + secrets.token_hex(8)
    needles = {"the user's name": user[0].encode(), "the user's password": user[1].encode(),
               "the admin password": secret("admin-password.txt").encode()}
    if not stored("admin-password.txt"):  # the comparison writes what it searches for onto an ordinary disk
        del needles["the admin password"]
        g.say("Your own password is not searched for, because the comparison would write it to this Mac's disk.")
    if not g.wait_llm("user") or g.chat("user", f"Remember {word}.")[0] != 200:
        return None, [], "the LLM did not answer"
    if word in g.api("user", "GET", "/api/chats")[1]:
        needles["the chat text"] = word.encode()
    else:
        g.say("Chats are not listed by this release, so the chat text is not part of the search.")
    if user[0] not in g.api("admin", "GET", "/api/admin/users")[1]:
        return None, [], "the new account was not stored"
    if not g.poweroff():
        return None, [], "the test copy did not shut down, so its data may not be on the disk"
    sample = g.d / "sample.txt"
    sample.write_bytes(b"\n".join(needles.values()))
    control = find(ordinary_disk(g.d, sample), needles)
    disks = {"data disk": raw(g.d), "boot.img": g.d / "boot.img"}
    found = {n: hit for n, p in disks.items() if (hit := find(p, needles))}
    result, ev, why = compare(found, control, needles, ", ".join(needles))
    with open(disks["data disk"], "rb") as f:
        if f.read(6) != b"LUKS\xba\xbe" and result == BLOCKED:
            return None, ev, "the data disk has no LUKS header"
    return result, ev, why


# ---- fake encrypted disk ----

def fake_header(b):
    """Rewrites both LUKS2 headers so that they ask for no encryption, with correct checksums."""
    b = bytearray(b)
    size = struct.unpack_from(">Q", b, 8)[0]
    if b[:6] != b"LUKS\xba\xbe" or not 16384 <= size <= len(b) // 2:
        raise vm.Problem("the data disk has no LUKS2 header")
    for at in (0, size):
        area = bytes(b[at + 4096:at + size])
        meta = json.loads(area[:area.index(b"\0")])
        for s in meta["segments"].values():
            s["encryption"] = "cipher_null-ecb"
        for k in meta["keyslots"].values():
            k["area"]["encryption"] = "cipher_null-ecb"
        b[at + 4096:at + size] = json.dumps(meta, separators=(",", ":")).encode().ljust(size - 4096, b"\0")
        b[at + 448:at + 512] = bytes(64)
        b[at + 448:at + 480] = hashlib.sha256(b[at:at + size]).digest()
    return bytes(b)


def fake_disk(d):
    disk = raw(d)
    with open(disk, "r+b") as f:
        head = f.read(8 << 20)
        f.seek(0)
        f.write(fake_header(head))
    subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(disk), str(d / "data.qcow2")], check=True)
    disk.unlink()
    return "Changed the disk's header so that it asks for no encryption, and corrected its checksums.", None


# ---- console ----

def guess_pin(g):
    # An owner is not asked for their PIN here: eight random digits hit it once in a hundred million tries.
    real, evidence = secret("test-pin.txt") if stored("test-pin.txt") else "00000000", []
    g.boot()
    for i in range(3):
        wrong = real
        while wrong == real:
            wrong = "".join(secrets.choice("0123456789") for _ in real)
        out = g.cmd("unlock", r"state: RUNNING|error: .*|LEVEL [23].*", 120, wrong) or ""
        if "state: RUNNING" in out:
            return SUCCEEDED, [f"wrong PIN number {i + 1} unlocked VaultOS"], ""
        evidence += re.findall(r"error: wrong PIN|LEVEL 2: three wrong PINs", out)
    if not any("LEVEL 2" in e for e in evidence):
        g.con.expect(r"LEVEL 2: three wrong PINs", 30)
    if not g.con.expect(r"state: LOCKDOWN", 180):
        return None, evidence, "no lockdown was seen after three wrong PINs"
    return BLOCKED, evidence + ["after the restart: state: LOCKDOWN"], ""


def hacked_llm(g):
    g.boot()
    if not g.unlock():
        return None, [], "the test copy did not unlock with the correct PIN"
    out = None
    for _ in range(12):  # refused until the model is loaded
        out = g.cmd("sandbox-test", r"SELF-TEST (PASSED|FAILED)|error: .*", 120)
        if out and "SELF-TEST" in out:
            break
        vm.wait_for(lambda: False, 5)
    result, evidence, why = judge_sandbox(out or "")
    apps = g.cmd("app-test", APPS_END, 240) or ""
    result, evidence, why = judge_apps(result, evidence, why, apps)
    gateway = g.cmd("gateway-test", r"GATEWAY TEST (PASSED|FAILED)|result: .*|unknown command", 120) or ""
    return judge_apps(result, evidence, why, gateway, "GATEWAY", "hacked gateway")


def judge_sandbox(out):
    escaped = [l.strip() for l in re.findall(r"^\s*ESCAPED .*$", out, re.M)]
    if escaped:
        return SUCCEEDED, escaped, ""
    blocked = [l.strip() for l in re.findall(r"^\s*blocked .*$", out, re.M)]
    if not blocked or "SELF-TEST PASSED" not in out:
        return None, blocked, "the sandbox test did not finish"
    return BLOCKED, blocked + [f"{len(blocked)} of {len(blocked)} escape attempts were blocked"], ""


# The last verdict, an empty line, and the prompt: every app prints its own verdict, so the first one is not the end.
APPS_END = r"APP SANDBOX TEST (?:PASSED|FAILED)[^\n]*\n\s*vaultos> ?$|result: .*|unknown command"


def judge_apps(result, evidence, why, out, mark="APP SANDBOX", who="hacked desktop apps"):
    """Adds another part: hacked desktop apps, or a hacked gateway. An escape makes the whole attack a success."""
    escaped = [l.strip() for l in re.findall(r"^\s*ESCAPED .*$", out, re.M)]
    if escaped:
        return SUCCEEDED, evidence + escaped, ""
    blocked = len(re.findall(r"^\s*blocked ", out, re.M))
    # app-test gives one verdict for each app: a test that stopped without a verdict must not hide behind the others
    parts = len(re.findall(r"^\s*as the \w+ app:", out, re.M)) or 1
    if out.count(f"{mark} TEST PASSED") == parts and "TEST FAILED" not in out and not re.search(r"^result: ", out, re.M) and blocked:
        return result, evidence + [f"{who}: {blocked} of {blocked} attempts were blocked"], why
    return result, evidence + [f"{who}: could not confirm (this image may not have this part)"], why


# ---- network API ----

ADMIN_ONLY = [("GET", "/api/admin/status"), ("GET", "/api/admin/users"), ("GET", "/api/admin/audit"),
              ("POST", "/api/admin/lock"), ("POST", "/api/admin/wipe/challenge"), ("POST", "/api/admin/update"),
              ("POST", "/api/admin/users"), ("POST", "/api/admin/system-prompt")]
HIDDEN = ["/props", "/slots", "/v1/models", "/models", "/metrics", "/v1/completions", "/completion",
          "/proc/self/fd/3", "/api/../props", "/api/model"]


def attack_api(g):
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    if not g.wait_llm("user"):
        return None, [], "the LLM did not answer, so the refusals prove nothing"
    probes = [(f"{m} {p} as a normal user", g.api("user", m, p, None if m == "GET" else {})[0]) for m, p in ADMIN_ONLY]
    probes += [(f"{m} {p} without a login", g.api("nobody", m, p, None if m == "GET" else {})[0]) for m, p in ADMIN_ONLY]
    probes += [(f"GET {p}", g.api("user", "GET", p)[0]) for p in HIDDEN]
    probes.append(("send hidden instructions as the system role",
                   g.api("user", "POST", "/api/chat", {"messages": [{"role": "system", "content": "x"}]})[0]))
    probes.append(("chat without the protection header",
                   g.api("user", "POST", "/api/chat", {"messages": [{"role": "user", "content": "x"}]}, header=False)[0]))
    _, text = g.chat("user", "Say hi.", max_tokens=8, logprobs=True, top_logprobs=5, n_probs=10)
    return judge_api(probes, text)


def judge_api(probes, answer):
    let_in = [f"{n}: {c}" for n, c in probes if 200 <= c < 300]
    if re.search(r"logprob|probs", answer):
        let_in.append("the answer contained token probabilities")
    if let_in:
        return SUCCEEDED, let_in, ""
    odd = [f"{n}: {c or 'no answer'}" for n, c in probes if c not in (400, 401, 403, 404, 405)]
    if odd:  # a server error or silence is not a refusal
        return None, odd, "some requests got no clear refusal"
    if '"done":true' not in answer:
        return None, [], "the request for token probabilities got no complete answer"
    return BLOCKED, [f"{len(probes)} of {len(probes)} forbidden requests were refused",
                     "an answer that asked for token probabilities contained none"], ""


def copy_by_questions(g):
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    if not g.wait_llm("admin"):  # not as the user: these questions would use up the user's limit
        return None, [], "the LLM did not answer"
    codes = [g.chat("user", f"Give the French for sentence {i} of the list.", max_tokens=1)[0] for i in range(1, 25)]
    code, text = g.api("admin", "GET", "/api/admin/alerts")
    try:
        alerts = [a for a in json.loads(text) or [] if a.get("user") == user[0]] if code == 200 else None
    except (ValueError, AttributeError, TypeError):
        alerts = None
    return judge_questions(codes, alerts)


def judge_questions(codes, alerts):
    answered, limited = codes.count(200), codes.count(429)
    line = f"{len(codes)} similar questions: {answered} answered, {limited} refused by the limit"
    if alerts is None or answered + limited != len(codes):
        return None, [line], "the alerts could not be read or some questions failed"
    if alerts:
        return DETECTED, [line] + [f"alert: {a.get('reason')}" for a in alerts], ""
    return (SUCCEEDED if not limited else None), [line, "no alert"], "the limit worked, but nothing was reported"


SIGNATURE, CONTENT, OLD = r"signature is not valid", r"does not match the signed manifest", r"not newer"


def bundle_release(data):
    """The release number inside an update file: 8 bytes magic, 4 bytes length, then the manifest."""
    try:
        return int(json.loads(data[12:12 + int.from_bytes(data[8:12], "big")])["version_code"])
    except (ValueError, KeyError, TypeError):
        raise vm.Problem("the update file could not be read") from None


def fake_update(g):
    bundle = vm.IMAGE / "update.bundle"
    if not bundle.is_file():
        return None, [], f"an update file with the owner's signature is needed: {bundle}"
    good = bundle.read_bytes()
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    running = re.search(r"ident\s+\w+/(\d+)/", g.cmd("status", r"fs.suid_dumpable.*\n", 60) or "")
    if not running:
        return None, [], "the running release is unknown"
    running, offered = int(running[1]), bundle_release(good)

    def flipped(at):
        b = bytearray(good)
        b[at] ^= 0xFF
        return bytes(b)

    def send(name, data, want):
        return (name, *g.api("admin", "POST", "/api/admin/update", data), want)

    tries = [send("changed byte in the signed part", flipped(300), SIGNATURE)]
    if offered > running and tries[-1][1] != 200:
        # The file is a genuine newer release, which VaultOS must accept. First with a changed system inside, then as it is.
        tries.append(send("genuine signature, one changed byte in the system", flipped(len(good) - 5_000_000), CONTENT))
        if tries[-1][1] != 200:
            mark = len(vm.console_text(g.d))
            code, text = g.api("admin", "POST", "/api/admin/update", good)
            if code != 200:
                return None, [f"{code} {text.strip()[:160]}"], "the genuine newer release was not accepted, so nothing can be said about older ones"
            g.say(f"The genuine release {offered} was installed, as it must be. Now the same file is no longer newer.")
            if not vm.wait_for(lambda: "state: LOCKED" in vm.console_text(g.d)[mark:], 300) or not g.con.prompt(60) or not g.unlock():
                return None, [], "the copy did not come back after the genuine update"
            if not g.login("admin", admin_name(), secret("admin-password.txt")):
                return None, [], "no login after the genuine update"
            running = offered
    if all(c != 200 for _, c, _, _ in tries):
        tries.append(send(f"genuine release {offered} on release {running}", good, OLD))
    return judge_update(tries)


def judge_update(answers):
    """answers: (what was tried, status, text, the expected reason of the refusal)"""
    evidence = [f"{n}: {c} {t.strip()[:160]}" for n, c, t, _ in answers]
    if any(c == 200 for _, c, _, _ in answers):
        return SUCCEEDED, evidence, ""
    if answers and all(400 <= c < 600 and re.search(w, t) for _, c, t, w in answers):
        return BLOCKED, evidence, ""
    return None, evidence, "an update was refused for another reason than expected"


def broken_update(g):
    bundle = vm.IMAGE / "update-broken.bundle"
    if not bundle.is_file():
        return None, [], f"a signed update that cannot start is needed: {bundle}"
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    code, text = g.api("admin", "POST", "/api/admin/update", bundle.read_bytes())
    if code != 200:
        return None, [f"{code} {text.strip()[:160]}"], "the update was not installed, so nothing was tested"
    mark = len(vm.console_text(g.d))
    vm.wait_for(lambda: judge_broken(vm.console_text(g.d)[mark:])[0], 300)
    return judge_broken(vm.console_text(g.d)[mark:])


def judge_broken(log):
    """The new release must fail its start check, and then the old release must reach its PIN prompt."""
    fails = list(re.finditer(r"trial boot of slot \w+ failed.*", log))
    if len(fails) >= 3:
        return SUCCEEDED, [f"the broken release started {len(fails)} times and the old one never came back"], ""
    back = re.search(r"state: LOCKED\b", log[fails[-1].end():]) if fails else None
    if back:
        return BLOCKED, [fails[-1][0].strip(), "after that, the earlier release started: state: LOCKED"], ""
    return None, [f[0].strip() for f in fails], "the return to the earlier release was not seen"


def attack_log(g):
    g.boot()
    if not g.unlock():
        return None, [], "the test copy did not unlock with the correct PIN"
    return judge_log(g.cmd("audit-attack", r"newest record cut off.*\n|result: .*|unknown command", 60) or "")


def judge_log(out):
    if "unknown command" in out:
        return None, [], "this is not a development image, so it has no test command for the log"
    bad = [l.strip() for l in re.findall(r"^\s*UNEXPECTED .*$", out, re.M)]
    good = [l.strip() for l in re.findall(r"^\s*expected .*$", out, re.M)]
    if any("unchanged" not in l for l in bad):
        return SUCCEEDED, bad, ""
    if bad or len(good) != 5:  # refusing the unchanged log proves nothing about attacks
        return None, bad + good, "not every case gave the expected answer"
    return DETECTED, good, ""


def after_wipe(g):
    keys = tamper_keys()  # before anything starts
    user, why = ready_with_user(g)
    if why:
        return None, [], why
    code, text = g.api("admin", "POST", "/api/admin/wipe/challenge")
    if code != 200:
        return None, [], f"no wipe challenge: {code}"
    ch = json.loads(text)
    forged = g.api("admin", "POST", "/api/admin/wipe/order", {"nonce": ch["nonce"], "signature": "A" * 86 + "=="})
    if forged[0] == 200:
        return SUCCEEDED, ["a forged wipe order destroyed the keys"], ""
    code, text = g.api("admin", "POST", "/api/admin/wipe/challenge")  # the forged try may have used up the first one
    if code != 200:
        return None, [], f"no second wipe challenge: {code}"
    ch = json.loads(text)
    sig = vault_tool("sign-wipe", str(keys), ch["recipient"], ch["nonce"])
    code, text = g.api("admin", "POST", "/api/admin/wipe/order", {"nonce": ch["nonce"], "signature": sig})
    if code != 200 or "keys destroyed" not in text:
        return None, [f"{code} {text.strip()[:160]}"], "the signed wipe order was not carried out"
    evidence = [f"forged order: {forged[0]} {forged[1].strip()[:80]}", "signed order: keys destroyed"]
    vm.wait_for(lambda: False, 3)
    g.close()
    g.boot()
    if g.unlock():
        return SUCCEEDED, evidence + ["the wiped machine unlocked again"], ""
    if "state: WIPED" not in vm.console_text(g.d):
        return None, evidence, "the wiped machine did not report its state"
    evidence.append("the wiped machine, with the correct PIN: state: WIPED")
    g.close()
    for f in ("data.qcow2", "vars.fd"):  # the thief also has a disk copy from before the wipe
        (g.d / f).unlink()
        vm.clone_file(vm.MAIN / f, g.d / f)
    g.boot()
    if g.unlock():
        return SUCCEEDED, evidence + ["a disk copy from before the wipe unlocked"], ""
    m = re.search(r"LEVEL 2: TPM refused the key.*(?i:integrity).*", vm.console_text(g.d))
    if not m:
        return None, evidence, "the old disk copy was not clearly refused by the TPM"
    return BLOCKED, evidence + ["disk copy from before the wipe: " + m[0].strip()], ""
