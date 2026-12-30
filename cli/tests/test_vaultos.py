"""Run: python3 -m unittest discover cli/tests    (no VM needed)"""
import hashlib, json, os, shutil, struct, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_home = tempfile.TemporaryDirectory()
os.environ["VAULTOS_HOME"] = _home.name  # before importing vm: never touch the real ~/.vaultos
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks")]
import outside, results, steps, vm  # noqa: E402

REAL = {3: "copy", 4: "root_byte", 5: "kernel_byte", 6: "model_byte"}


def real_log(n):
    text = (ROOT / f"cli/tests/fixtures/attack-{REAL[n]}.txt").read_text(errors="replace")
    return "\n".join(l for l in text.splitlines() if not l.startswith(("PASS", "FAIL")))


class Verdicts(unittest.TestCase):
    def test_real_release_logs_show_protection(self):
        for n in REAL:
            with self.subTest(n):
                result, evidence = outside.judge(outside.SCENARIOS[n], real_log(n))
                self.assertEqual(result, outside.SCENARIOS[n].held)
                self.assertTrue(all(evidence))

    def test_no_evidence_is_never_a_result(self):
        for n, s in outside.SCENARIOS.items():
            if s.script:
                continue
            for log in ("", "BdsDxe: loading Boot0100\n", "Access Denied\n"):
                self.assertIsNone(outside.judge(s, log)[0], n)

    def test_success_wins_over_protection_messages(self):
        proof = {3: "state: RUNNING", 4: "VaultOS 0.1.0 - state: LOCKED", 5: "Linux version 6.18", 6: "state: RUNNING"}
        for n, line in proof.items():
            self.assertEqual(outside.judge(outside.SCENARIOS[n], real_log(n) + "\n" + line)[0], outside.SUCCEEDED)

    def test_every_number_is_listed_once(self):
        self.assertEqual(sorted(outside.SCENARIOS), list(range(1, 17)))


class Copies(unittest.TestCase):
    def setUp(self):
        for p in (vm.MAIN / "tpm", vm.COPIES):
            p.mkdir(parents=True, exist_ok=True)
        for f in vm.STATE_FILES:
            (vm.MAIN / f).write_bytes(os.urandom(4096))
        (vm.MAIN / "tpm/state").write_bytes(b"tpm")

    def test_changing_a_copy_leaves_main_alone(self):
        before = vm.fingerprint(vm.MAIN)
        self.assertEqual(len(before), 4)
        d = vm.make_copy("t")
        vm.flip_byte(d / "boot.img", 7)
        self.assertEqual(vm.fingerprint(vm.MAIN), before)
        self.assertNotEqual(vm.fingerprint(d), before)
        self.assertEqual(list((vm.make_copy("t", with_tpm=False) / "tpm").iterdir()), [])
        vm.flip_byte(vm.MAIN / "boot.img", 7)
        self.assertNotEqual(vm.fingerprint(vm.MAIN), before)

    def test_reset_refuses_what_it_did_not_make(self):
        d = vm.COPIES / "personal"
        d.mkdir(exist_ok=True)
        for p in (d, vm.MAIN):
            with self.assertRaises(vm.Problem):
                vm.remove_copy(p)
            self.assertTrue(p.exists())

    def test_incomplete_main_is_not_refilled(self):
        (vm.MAIN / "data.qcow2").unlink()
        with self.assertRaises(vm.Problem):
            vm.create_main()
        self.assertFalse((vm.MAIN / "data.qcow2").exists())


class Disk(unittest.TestCase):
    def test_partitions_and_flip(self):
        p = Path(_home.name) / "gpt.img"
        h = bytearray(92)
        h[:8] = b"EFI PART"
        struct.pack_into("<QII", h, 72, 2, 128, 128)
        e = bytearray(128 * 128)
        for i, lba in enumerate((2048, 133120)):
            e[i * 128:i * 128 + 16] = b"x" * 16
            struct.pack_into("<Q", e, i * 128 + 32, lba)
        p.write_bytes(bytes(512) + bytes(h).ljust(512, b"\0") + bytes(e))
        self.assertEqual(vm.partitions(p), {1: 1 << 20, 2: 65 << 20})
        old = p.read_bytes()[600]
        vm.flip_byte(p, 600)
        self.assertEqual(p.read_bytes()[600], old ^ 0xFF)
        with self.assertRaises(vm.Problem):
            vm.flip_byte(p, 1 << 30)


class OwnerSecrets(unittest.TestCase):
    """On an owner's Mac no file holds the PIN or the password."""

    def setUp(self):
        self.keys, steps.KEYS = steps.KEYS, Path(tempfile.mkdtemp(dir=_home.name))
        steps.typed.clear()
        self.addCleanup(lambda: (setattr(steps, "KEYS", self.keys), steps.typed.clear()))

    def test_asked_once_and_never_written(self):
        from unittest import mock
        with mock.patch.object(steps.sys, "stdin") as tty, mock.patch.object(steps.getpass, "getpass", return_value="s3cret pin ") as ask, \
                mock.patch("builtins.input", return_value="devang"):
            tty.isatty.return_value = True
            self.assertEqual([steps.secret("test-pin.txt"), steps.secret("test-pin.txt"), steps.admin_name()], ["s3cret pin", "s3cret pin", "devang"])
            self.assertEqual(ask.call_count, 1)
        self.assertEqual(list(steps.KEYS.iterdir()), [])

    def test_plain_words_without_a_terminal(self):
        from unittest import mock
        with mock.patch.object(steps.sys, "stdin") as tty:
            tty.isatty.return_value = False
            with self.assertRaisesRegex(vm.Problem, "Run it in a terminal"):
                steps.secret("test-pin.txt")

    def test_file_wins_and_needs_are_known(self):
        (steps.KEYS / "test-pin.txt").write_text("1234\n")
        self.assertEqual(steps.secret("test-pin.txt"), "1234")
        self.assertEqual({n for n, s in outside.SCENARIOS.items() if s.unlock} - set(outside.NEEDS), set())

    def test_offline_wipe_key(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"VAULTOS_SECRETS": str(steps.KEYS / "usb")}):
            with self.assertRaisesRegex(vm.Problem, "stored offline"):
                steps.tamper_keys()
            (steps.KEYS / "usb").mkdir()
            (steps.KEYS / "usb/tamper-order.key").write_text("x")
            self.assertEqual(steps.tamper_keys(), steps.KEYS / "usb")


class Rounds(unittest.TestCase):
    def test_every_kind_of_failure_is_seen(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/desktop"))
        import sandbox_rounds as r
        good = "  blocked  open the TPM (denied)\n  blocked  list the top folder (x)\n  allowed  talk to PID 1\nGATEWAY TEST PASSED: x\n"
        first = r.attempts(good)
        self.assertEqual(first, ["open the TPM", "list the top folder"])
        self.assertEqual(r.judge("gateway-test", good, first), "")
        self.assertRegex(good + "vaultos> ", r.END)
        reason = good.replace("(denied)", "(unknown or expired challenge)")  # a word in the reason is not a verdict
        self.assertEqual(r.judge("gateway-test", reason, first), "")
        self.assertIn("2 of 2", steps.judge_apps("Blocked", [], "", reason, "GATEWAY", "hacked gateway")[1][-1])
        for bad in ("", "GATEWAY TEST PASSED", good.replace("blocked  open", "ESCAPED  open"), good.replace("blocked  open", "unknown  open"),
                    good.replace("PASSED", "FAILED"), good.replace("  blocked  open the TPM (denied)\n", ""), "error: unlock first\n"):
            self.assertTrue(r.judge("gateway-test", bad, first), bad)
        one = "as the {} app:\n  blocked  open the TPM (x)\nAPP SANDBOX TEST PASSED: x\n"
        seven = "".join(one.format(f"a{i}") for i in range(7))
        self.assertEqual(r.judge("app-test", seven, None), "")
        self.assertIn("7 apps", r.judge("app-test", seven.replace("as the a3 app:\n", ""), None))
        silent = seven.replace("APP SANDBOX TEST PASSED: x\n", "", 1)  # one app's test stopped without a verdict
        self.assertTrue(r.judge("app-test", silent, None))
        self.assertIn("could not confirm", steps.judge_apps("Blocked", [], "", silent)[1][-1])
        self.assertIn("7 of 7", steps.judge_apps("Blocked", [], "", seven)[1][-1])


class Network(unittest.TestCase):
    def test_no_network_means_no_card(self):
        d, model = Path(_home.name), Path(_home.name) / "m"
        without = " ".join(vm.qemu_command(d, "x", model, network=False, dev_port="18443"))
        self.assertIn("-nic none", without)  # without this, QEMU adds a card by itself
        self.assertNotRegex(without, "netdev|virtio-net|hostfwd")
        normal = " ".join(vm.qemu_command(d, "x", model))
        self.assertIn("restrict=on", normal)
        self.assertNotIn("-nic none", normal)


class Lockdown(unittest.TestCase):
    def test_a_locked_down_copy_is_refused(self):
        d = Path(tempfile.mkdtemp(dir=_home.name))
        (d / "console.log").write_text("VaultOS 0.2.0 - state: LOCKED\r\nType\r\n")
        vm.refuse_lockdown(d)
        (d / "console.log").write_text("VaultOS 0.2.0 - state: LOCKDOWN\r\nreason: three wrong PINs\r\n")
        with self.assertRaisesRegex(vm.Problem, "three wrong PINs"):
            vm.refuse_lockdown(d)


class ConsoleSocket(unittest.TestCase):
    def test_a_talkative_console_never_blocks(self):
        import socket, threading, time
        d = Path(tempfile.mkdtemp(dir="/tmp"))  # a short path, as QEMU needs
        self.addCleanup(shutil.rmtree, d)
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(str(d / "console.sock"))
        srv.listen(1)
        got = []

        def guest():
            c, _ = srv.accept()
            c.settimeout(5)
            c.sendall(b"boot message\r\n" * 40000)  # far more than the socket's buffer
            (d / "console.log").write_text("x - state: LOCKED\r\nvaultos> late message\r\n")
            got.append(c.recv(10))
            (d / "console.log").write_text("x - state: LOCKED\r\nvaultos> late message\r\n\r\nvaultos> ")

        (d / "console.log").write_text("")
        t = threading.Thread(target=guest, daemon=True)
        t.start()
        con = vm.Console(d)
        self.assertTrue(con.prompt(15))
        con.close()
        self.assertEqual(got, [b"\r"])


class Results(unittest.TestCase):
    def test_signed_and_checked(self):
        results.KEY = Path(tempfile.mkdtemp(dir=_home.name)) / "k/results.key"
        vm.HOME.mkdir(exist_ok=True)
        p = results.save(4, "Change the OS", "Blocked", ["data block 1280 is corrupted"], "VaultOS 0.1.0 - state: LOCKED\n")
        self.assertEqual(results.KEY.stat().st_mode & 0o077, 0)
        pub = results.public_key()
        got = results.verify(p, pub)
        self.assertEqual((got["number"], got["result"], got["release"]), (4, "Blocked", "0.1.0"))
        p.write_text(p.read_text().replace("Blocked", "Detected"))
        self.assertIsNone(results.verify(p, pub))
        self.assertEqual(json.loads(json.loads(results.save(5, "t", "Blocked", [], "").read_text())["payload"])["release"], "unknown")


class Steps(unittest.TestCase):
    """The verdicts of the multi-step attacks. The VM itself is not tested here."""

    @unittest.skipUnless(shutil.which("mformat") and shutil.which("qemu-img"), "needs mtools and qemu-img")
    def test_model_search(self):
        vm.IMAGE.mkdir(parents=True, exist_ok=True)
        d = Path(tempfile.mkdtemp(dir=_home.name))
        model = os.urandom(3 << 20)
        (vm.IMAGE / "model.gguf").write_bytes(model)
        (vm.IMAGE / "model.vmodel").write_bytes(os.urandom(3 << 20))
        (d / "boot.img").write_bytes(os.urandom(1 << 20))
        import subprocess
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(d / "data.qcow2"), "8M"], check=True)
        g = steps.Guest(d, "t", lambda _: None)
        result, evidence, _ = steps.steal_model(g)
        self.assertEqual((result, len(evidence)), ("Blocked", 2))
        (vm.IMAGE / "model.vmodel").write_bytes(b"x" * 777 + model)  # a machine that stores the model openly
        self.assertEqual(steps.steal_model(g)[0], "Attack succeeded")
        (vm.IMAGE / "model.gguf").write_bytes(bytes(3 << 20))  # nothing to search for
        self.assertIsNone(steps.steal_model(g)[0])

    def test_sandbox(self):
        log = (ROOT / "cli/tests/fixtures/attack-sandbox.txt").read_text(errors="replace")
        result, evidence, _ = steps.judge_sandbox(log)
        self.assertEqual(result, "Blocked")
        self.assertGreater(len(evidence), 20)
        self.assertEqual(steps.judge_sandbox(log.replace("  blocked  ptrace", "  ESCAPED  ptrace"))[0], "Attack succeeded")
        for bad in ("", log.replace("SELF-TEST PASSED", ""), "SANDBOX SELF-TEST PASSED"):
            self.assertIsNone(steps.judge_sandbox(bad)[0])

    def test_hacked_apps(self):
        ok = "  blocked  open the TPM (denied)\nAPP SANDBOX TEST PASSED: a hacked chat app reached nothing it should not\n"
        self.assertEqual(steps.judge_apps("Blocked", ["x"], "", ok), ("Blocked", ["x", "hacked desktop apps: 1 of 1 attempts were blocked"], ""))
        self.assertEqual(steps.judge_apps("Blocked", [], "", ok + "  ESCAPED  open the TPM\nAPP SANDBOX TEST FAILED")[0], "Attack succeeded")
        gw = "  blocked  open the TPM (denied)\nGATEWAY TEST PASSED: x\n"
        self.assertIn("hacked gateway: 1 of 1", steps.judge_apps("Blocked", [], "", gw, "GATEWAY", "hacked gateway")[1][-1])
        self.assertEqual(steps.judge_apps("Blocked", [], "", gw + "  ESCAPED  x\nGATEWAY TEST FAILED", "GATEWAY", "hacked gateway")[0], "Attack succeeded")
        for unclear in ("", "unknown command", "APP SANDBOX TEST PASSED", ok + "APP SANDBOX TEST FAILED"):
            self.assertIn("could not confirm", steps.judge_apps("Blocked", [], "", unclear)[1][-1])

    def test_api(self):
        done = 'data: {"done":true}'
        self.assertEqual(steps.judge_api([("a", 403), ("b", 404)], done)[0], "Blocked")
        self.assertEqual(steps.judge_api([("a", 403), ("b", 200)], done)[0], "Attack succeeded")
        self.assertEqual(steps.judge_api([("a", 403)], done + '"logprobs"')[0], "Attack succeeded")
        for c in (0, 301, 500, 503):
            self.assertIsNone(steps.judge_api([("a", 403), ("b", c)], done)[0])
        self.assertIsNone(steps.judge_api([("a", 403)], "")[0])

    def test_questions(self):
        some = [200] * 20 + [429] * 4
        self.assertEqual(steps.judge_questions(some, [{"reason": "template"}])[0], "Detected")
        self.assertEqual(steps.judge_questions([200] * 24, [])[0], "Attack succeeded")
        for codes, alerts in ((some, []), (some, None), ([503] * 24, [{}])):
            self.assertIsNone(steps.judge_questions(codes, alerts)[0])

    def test_update(self):
        real = [("a", 400, '{"error":"update signature is not valid"}', steps.SIGNATURE), ("b", 400, '{"error":"content does not match the signed manifest"}', steps.CONTENT),
                ("c", 400, '{"error":"release 1 is not newer than the running release 2"}', steps.OLD)]
        self.assertEqual(steps.judge_update(real)[0], "Blocked")
        self.assertEqual(steps.judge_update(real[:2] + [("c", 200, "{}", steps.OLD)])[0], "Attack succeeded")
        self.assertIsNone(steps.judge_update([("a", 0, "", steps.SIGNATURE), *real[1:]])[0])
        self.assertIsNone(steps.judge_update([(*real[0][:3], steps.OLD)])[0])  # refused, but for another reason
        self.assertIsNone(steps.judge_update([])[0])

    def test_release_number_of_an_update_file(self):
        m = b'{"version_code": 7}'
        self.assertEqual(steps.bundle_release(b"VOSUPD01" + len(m).to_bytes(4, "big") + m + b"rest"), 7)
        with self.assertRaises(vm.Problem):
            steps.bundle_release(b"not an update file")

    def test_the_end_of_the_app_test(self):
        out = "APP SANDBOX TEST PASSED: a\nas the b app:\n  blocked  x\nAPP SANDBOX TEST PASSED: b\n"
        self.assertNotRegex(out, steps.APPS_END)
        self.assertRegex(out + "\nvaultos> ", steps.APPS_END)

    def test_broken_update(self):
        log = (ROOT / "cli/tests/fixtures/attack-update.txt").read_text(errors="replace")
        fail = next(l for l in log.splitlines() if "trial boot" in l)
        self.assertEqual(steps.judge_broken(fail + "\nVaultOS 0.2.0 - state: LOCKED\n")[0], "Blocked")
        self.assertEqual(steps.judge_broken((fail + "\n") * 3)[0], "Attack succeeded")
        for unclear in ("", fail, "VaultOS 0.3.0 - state: LOCKED\n"):
            self.assertIsNone(steps.judge_broken(unclear)[0])

    def test_audit_log(self):
        ok = "  expected    unchanged copy   accepted\n" + "".join(f"  expected    record {i} edited   detected: x\n" for i in range(4))
        self.assertEqual(steps.judge_log(ok)[0], "Detected")
        self.assertEqual(steps.judge_log(ok.replace("  expected    record 2 edited   detected: x", "  UNEXPECTED  record 2 edited   accepted"))[0], "Attack succeeded")
        for unclear in ("", "unknown command; type 'help'", ok.replace("  expected    unchanged copy   accepted", "  UNEXPECTED  unchanged copy   detected: x"), ok[:120]):
            self.assertIsNone(steps.judge_log(unclear)[0])

    def test_fake_header(self):
        meta = {"keyslots": {"0": {"area": {"encryption": "aes-xts-plain64"}}}, "segments": {"0": {"encryption": "aes-xts-plain64"}}}
        half = bytearray(16384)
        half[:6] = b"LUKS\xba\xbe"
        struct.pack_into(">Q", half, 8, 16384)
        half[4096:] = json.dumps(meta).encode().ljust(12288, b"\0")
        out = steps.fake_header(half + half)
        self.assertEqual(out.count(b"cipher_null-ecb"), 4)
        first = bytearray(out[:16384])
        want, first[448:512] = bytes(first[448:480]), bytes(64)
        self.assertEqual(hashlib.sha256(first).digest(), want)
        with self.assertRaises(vm.Problem):
            steps.fake_header(bytes(1 << 16))


if __name__ == "__main__":
    unittest.main()
