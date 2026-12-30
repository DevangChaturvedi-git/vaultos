#!/usr/bin/env python3
"""Uses the real VaultOS desktop like a person: reads the screen, clicks words, types, and checks what appears.

usage: desktop_test.py [part ...]      parts: see TESTS; without one, all of them
Runs on a throwaway copy of the switched-off main VM, made by cli/dev_setup.py from an image with a desktop. Keys, clicks
and pictures go through the VM's virtual hardware. macOS's text recognition reads the pictures; nothing leaves this Mac.
Pictures and report: ~/.vaultos/desktop-test/.
"""
import difflib, json, os, re, secrets, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks"), str(ROOT / "tests/mac")]
os.environ["VAULTOS_HEADLESS"] = "1"
import steps, uivm, vm  # noqa: E402

OUT = vm.HOME / "desktop-test"
READER = Path(__file__).with_name("read_screen.js")


class Missing(Exception):
    pass


LOOKALIKE = str.maketrans("АВЕКМНОРСТХасеорху", "ABEKMHOPCTXaceopxy")  # Cyrillic letters that look like ours


class Reader:
    """One process that reads pictures. A picture that cannot be read stops the test: an unread screen proves nothing."""

    def __init__(self):
        self.p = None

    def words(self, picture):
        why = ""
        for _ in range(4):  # it can fail for a moment when the Mac is busy
            if self.p is None or self.p.poll() is not None:
                self.p = subprocess.Popen(["osascript", "-l", "JavaScript", str(READER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            try:
                self.p.stdin.write(f"{picture}\n")
                self.p.stdin.flush()
                answer = json.loads(self.p.stdout.readline() or '{"error": "the reader stopped"}')
            except (OSError, ValueError) as e:
                answer = {"error": str(e)}
            if "words" in answer:
                return [{**w, "t": w["t"].translate(LOOKALIKE)} for w in answer["words"]]
            why = answer["error"]
            self.close()
            time.sleep(1)
        raise vm.Problem(f"the picture {picture} could not be read: {why}")

    def close(self):
        if self.p:
            self.p.kill()
            self.p.communicate()
            self.p = None


def same(want, got):
    """The reader sometimes mixes up letters like O and 0, so small differences are allowed in longer words."""
    a, b = want.lower(), got.lower()
    return a in b or len(a) >= 8 and difflib.SequenceMatcher(None, a, b).ratio() > 0.9


class Desktop:
    slow = 1  # an emulated PC needs many times longer

    def __init__(self, d):
        self.d, self.n, self.words, self.reader = d, 0, [], Reader()
        here = os.getcwd()
        os.chdir(d)  # short socket path
        self.q = uivm.QMP("qmp.sock")
        os.chdir(here)

    def look(self, name=None):
        self.n += 1
        p = OUT / (f"{self.n:03}-{name}.png" if name else "now.png")
        self.q.shot(str(p))
        self.words = self.reader.words(p)
        return self.words

    def text(self):
        return "\n".join(w["t"] for w in self.words)

    def find(self, want, last=False, below=0, right_of=0, row=None):
        """row: only words on the same line as this y"""
        hits = [w for w in self.words if same(want, w["t"]) and w["y"] >= below and w["x"] >= right_of
                and (row is None or abs(w["y"] + w["h"] / 2 - row) < 18)]
        # the closest match first: a button "Settings" before a sentence that contains the word
        hits.sort(key=lambda w: (len(w["t"]) - len(want), -w["y"] if last else w["y"]))
        return hits[0] if hits else None

    def wait(self, want, seconds=30, **kw):
        end = time.monotonic() + seconds * self.slow
        while True:
            self.look()
            w = self.find(want, **kw)
            if w:
                return w
            if time.monotonic() > end:
                self.look("missing-" + re.sub(r"\W+", "-", want)[:30])
                raise Missing(f"{want!r} did not appear within {seconds} s. On screen: {self.text()[:400]!r}")
            time.sleep(0.5)

    def absent(self, *unwanted, proof):
        """True only if none of the words is on a screen that certainly shows `proof`."""
        self.wait(proof)
        return not any(self.find(u) for u in unwanted)

    def gone(self, want, seconds=20):
        end = time.monotonic() + seconds * self.slow
        while self.find(want) if self.look() is not None else True:
            if time.monotonic() > end:
                raise Missing(f"{want!r} is still on screen after {seconds} s")
            time.sleep(0.5)

    def click(self, want, seconds=20, **kw):
        w = self.wait(want, seconds, **kw)
        for _ in range(20):  # a screen that is still being rearranged would move the button away from the click
            time.sleep(0.15)
            self.look()
            again = self.find(want, **kw)
            still = again and abs(again["x"] - w["x"]) < 4 and abs(again["y"] - w["y"]) < 4
            w = again or w
            if still:
                break
        x, y = w["x"] + w["w"] / 2, w["y"] + w["h"] / 2
        self.q.move(x - 40, y)
        self.q.move(x, y)
        self.q.button(True)
        self.q.button(False)
        time.sleep(0.2)
        self.q.move(960, 900)  # away again: the pointer would cover the next word to read
        time.sleep(0.2)

    def type(self, text):
        self.q.text(text)

    def wheel(self, clicks):
        """Turns the mouse wheel; a positive number moves the page down."""
        button = "wheel-down" if clicks > 0 else "wheel-up"
        for _ in range(abs(clicks)):
            for down in (True, False):
                self.q.cmd("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": button}}])
        time.sleep(0.5)

    def scroll_to(self, want):
        """Scrolls the page under the pointer until the word is comfortably inside the window."""
        self.q.move(960, 540)
        self.wheel(-60)
        for _ in range(30):
            self.look()
            w = self.find(want)
            if w and w["y"] < 800:
                return w
            self.wheel(2)
        raise Missing(f"{want!r} was not found by scrolling. On screen: {self.text()[:400]!r}")

    def on_row(self, name, button):
        """Clicks a button on the line that begins with the name."""
        w = self.scroll_to(name)
        self.click(button, row=w["y"] + w["h"] / 2)

    def key(self, combo):
        self.q.keys(*combo.split("+"))
        time.sleep(0.3)

    def open(self, app, sign):
        self.q.move(960, 900)  # the pointer must not cover a name in the dock
        self.click(app, last=True, below=950)  # the dock is at the bottom
        self.q.move(960, 900)
        self.wait(sign)
        self.look(app.replace(" ", "-").lower())

    def close(self):
        self.key("ctrl+q")
        time.sleep(0.8)

    def brightness(self):
        """Average brightness of the screen, 0 to 255, from a small copy of the picture."""
        self.q.shot(str(OUT / "now.png"))
        subprocess.run(["sips", "-z", "8", "8", "-s", "format", "bmp", str(OUT / "now.png"), "--out", str(OUT / "now.bmp")], capture_output=True, check=True)
        b = (OUT / "now.bmp").read_bytes()
        px = b[int.from_bytes(b[10:14], "little"):]
        return sum(px) / len(px)


def login(s, user, password):
    s.wait("Log in", 60)
    s.type(user + "\t")
    loading = None  # when the desktop honestly said that the LLM does not answer yet
    for again in range(4):
        s.type(password)
        s.key("ret")
        end = time.monotonic() + 90 * s.slow
        while True:
            s.look()
            if s.find("LLM ready"):
                s.look("desktop-" + user)
                if loading:
                    print(f"NOTE  the desktop said \"LLM not ready\" for {time.monotonic() - loading:.1f} s, then \"LLM ready\"", flush=True)
                return
            if not loading and s.find("LLM not ready"):
                loading = time.monotonic()
                s.look("llm-not-ready")
            if s.find("The login service did not answer"):
                break  # the login screen can appear a moment before the service: type the password again, like a person
            if time.monotonic() > end:
                raise Missing(f"no desktop after the login. On screen: {s.text()[:300]!r}")
            time.sleep(0.3)
        print(f"NOTE  the login service was not ready yet (attempt {again + 1})", flush=True)
        time.sleep(2)
    raise Missing("the login service did not answer four times")


def back_to_desktop(s):
    """After a failure: whatever is on screen, the next part starts on an empty desktop."""
    s.look()
    if s.find("Log in") and s.find("Password") and not s.find("LLM ready"):
        print("NOTE  the desktop had ended and shows the login screen", flush=True)
        login(s, "admin", steps.secret("admin-password.txt"))
    elif s.find("Locked"):
        s.type(steps.secret("admin-password.txt"))
        s.key("ret")
        s.wait("LLM ready", 30)
    for _ in range(3):
        s.close()


def t_chat(s, c):
    s.open("Chat", "New chat")
    s.click("Message")
    s.type("What is 17 times 23? Answer with the number only.\n")
    s.wait("391", 60)
    speed = s.wait("tokens/s", 60)["t"]
    s.look("chat-answer")
    c("the real LLM answers 17 x 23 = 391", True, speed)
    s.type("Write a story of at least 500 words about a lighthouse.\n")
    s.wait("Stop", 20, below=700)
    time.sleep(2)
    s.click("Stop", below=700)
    s.wait("Stopped", 20)
    s.look("chat-stopped")
    c("Stop ends the answer", True)
    s.click("New chat")
    s.wait("Ask the private LLM")
    s.click("What is 17 times 23", 20)  # the title in the list
    s.wait("391", 20)
    s.look("chat-history")
    c("a saved chat opens again", True)
    s.close()


def t_security(s, c):
    s.open("Security Centre", "Check now")
    s.look("security")
    names = ["Secure Boot", "System integrity", "Disk encryption", "Model encryption", "TPM", "LLM sandbox", "Firewall", "Network API", "Tamper level"]
    missing = [n for n in names if not s.find(n)]
    c("all nine checks are shown", not missing, f"missing: {missing}" if missing else "")
    bad = [w["t"] for w in s.words if same("Failed", w["t"]) or "Could not confirm" in w["t"]]
    c("no check failed or is unknown", not bad, str(bad) if bad else f"{sum('OK' in w['t'] for w in s.words)} shown as OK")
    for name in ("Network API", "Tamper level"):  # a warning is not a failure, but it must be seen and explained
        line = s.find(name)
        if line and s.find("Warning", row=line["y"] + line["h"] / 2):
            s.click(name, right_of=0)
            s.wait("Evidence")
            time.sleep(0.5)
            s.look("warning-" + name.replace(" ", "-").lower())
            side = [w["t"] for w in sorted(s.words, key=lambda w: w["y"]) if w["x"] > 900 and 360 < w["y"] < 820]
            print(f"NOTE  {name} shows a warning: " + " ".join(side)[:300], flush=True)  # true for a development image: API on, first start without a model
    s.click("TPM")
    s.wait("Evidence")
    c("a check shows its evidence", "anti-rollback counter" in s.text() or "PCR" in s.text())
    s.close()


def t_attacklab(s, c):
    s.open("Attack Lab", "Run attack")
    s.click("Hacked LLM process")
    s.click("Run attack")
    s.wait("Evidence from this run", 90)
    s.look("attacklab-llm")
    c("Hacked LLM process: Blocked", bool(s.find("Blocked")), next((w["t"] for w in s.words if "blocked" in w["t"].lower()), ""))
    s.click("Bad input")
    s.click("Run attack")
    s.wait("Evidence from this run", 60)
    c("Bad input: Blocked", bool(s.find("Blocked")))
    s.close()


def t_activity(s, c):
    s.open("Activity", "Search the log")
    s.wait("Logged in")
    c("the log is shown and unchanged", bool(s.find("No changed or missing entries")))
    s.click("Search the log")
    s.type("unlocked")
    s.wait("VaultOS was unlocked")
    s.look("activity-search")
    c("the search finds an event", s.absent("Logged in", proof="VaultOS was unlocked"))
    s.close()


def t_monitor(s, c):
    s.open("System monitor", "Process")
    s.wait("llama-server")
    c("the LLM process and the memory are shown", bool(s.find("Memory")), s.find("llama-server")["t"])
    s.close()


def t_console(s, c):
    s.open("Console", "Type a command")
    s.type("status\n")
    s.wait("key_access_closed", 30)  # the end of the real answer
    c("status works", bool(s.find("6.18")), next((w["t"] for w in s.words if "6.18" in w["t"]), ""))
    s.type("ls\n")
    s.wait("VaultOS has no shell")
    s.look("console")
    c("a shell command is refused", True)
    s.close()


def t_settings(s, c):
    s.open("Settings", "Display")
    dark = s.brightness()
    s.click("Light")
    time.sleep(1.5)
    s.look("settings-light")
    light = s.brightness()
    c("Light changes the look", light > dark + 30, f"brightness {dark:.0f} to {light:.0f}")
    time.sleep(4)  # the shell reads the settings every 3 seconds
    s.look("settings-light-shell")
    c("the bar and the window frame follow", s.brightness() > 150, f"brightness {dark:.0f} to {s.brightness():.0f}")  # with a light window only it is about 75
    s.click("Dark")
    time.sleep(5)
    c("Dark changes it back", abs(s.brightness() - dark) < 25)
    s.look()
    before = s.find("Your account")["w"]
    s.click("125%")
    time.sleep(1.5)
    s.look("settings-125")
    after = s.find("Your account")
    c("125% makes the text larger", bool(after) and after["w"] > before * 1.1)
    s.click("150%")
    time.sleep(1.5)
    s.look("settings-150")
    larger = s.find("Your account")
    c("150% makes it larger again", bool(larger) and larger["w"] > after["w"] * 1.05)
    s.click("100%")
    time.sleep(1)
    s.close()


def t_user(s, c):
    """A normal user, made through the screen by the admin."""
    pw = secrets.token_hex(9)
    s.open("Settings", "Display")
    s.scroll_to("Create account")
    s.click("New user name")
    s.type("tester\t" + pw)
    s.click("Create account")
    s.wait("Account created")
    s.look("settings-user")
    c("the admin makes an account", True)
    s.close()
    s.click("admin", below=0)
    s.click("Log out")
    login(s, "tester", pw)
    c("the new user logs in", True)
    s.wait("Attack Lab", below=950)  # the dock is there and was read
    c("the user has no Activity app", not s.find("Activity", below=950))
    s.open("Attack Lab", "Run attack")
    s.click("Normal user tries admin actions")
    s.click("Run attack")
    s.wait("Evidence from this run", 60)
    s.look("attacklab-user")
    c("Normal user tries admin actions: Blocked", bool(s.find("Blocked")))
    s.close()
    s.open("Settings", "Display")
    s.look("settings-of-user")
    c("the user sees no account management", s.absent("Create account", "Change PIN", proof="Your account"))
    s.close()
    s.click("tester", below=0)
    s.click("Log out")
    login(s, "admin", steps.secret("admin-password.txt"))


def t_lock(s, c):
    s.key("ctrl+alt+l")
    s.wait("Locked")
    s.look("locked")
    c("the lock screen hides the desktop", s.absent("LLM ready", "Security Centre", proof="Locked"))
    s.type("wrong password\n")
    s.wait("wrong user name or password", 20)
    c("a wrong password does not unlock", True)
    s.type(steps.secret("admin-password.txt"))
    s.key("ret")
    s.wait("LLM ready", 30)
    c("the right password unlocks", True)


def t_shortcuts(s, c):
    s.open("Chat", "Ask the private LLM")
    s.open("Console", "Type a command")
    s.key("ctrl+tab")   # now Chat is the active window
    s.key("ctrl+q")
    s.wait("Type a command")
    c("Ctrl+Tab changes the active window and Ctrl+Q closes it", s.absent("Ask the private LLM", proof="Type a command"))
    s.key("ctrl+m")
    s.gone("Type a command")
    c("Ctrl+M hides the window", s.absent("Type a command", proof="LLM ready"))
    s.click("Console", last=True, below=950)
    s.wait("Type a command")
    c("the dock brings it back", True)
    s.key("ctrl+alt+backspace")
    time.sleep(3)
    s.look("zap")
    c("Ctrl+Alt+Backspace does not end the desktop", bool(s.find("Type a command")) and bool(s.find("LLM ready")))
    s.key("ctrl+alt+l")
    s.wait("Locked")
    c("Ctrl+Alt+L locks, and hides the open window", s.absent("Type a command", proof="Locked"))
    s.type(steps.secret("admin-password.txt"))
    s.key("ret")
    s.wait("Type a command", 30)
    c("the window is still there after unlocking", True)
    s.close()


def t_accounts(s, c):
    pw = secrets.token_hex(9)
    s.open("Settings", "Display")
    s.scroll_to("Create account")
    s.click("New user name")
    s.type("helper\t" + pw)
    s.click("Create account")
    s.scroll_to("helper, user")
    s.on_row("helper, user", "Disable")
    s.wait("helper, user, disabled")
    c("Disable works", True)
    s.on_row("helper, user, disabled", "Enable")
    s.gone("helper, user, disabled")
    c("Enable works", s.absent("helper, user, disabled", proof="helper, user"))
    s.on_row("helper, user", "Delete")
    s.click("Keep")
    s.gone("Yes, delete")
    c("Delete asks first, and Keep keeps the account", bool(s.find("helper, user")))
    s.on_row("helper, user", "Delete")
    s.click("Yes, delete")
    s.gone("helper, user")
    c("Yes, delete removes the account", s.absent("helper, user", proof="Accounts"))
    s.scroll_to("Questions per minute")
    s.click("Save", row=s.find("Questions per minute")["y"] + 8)
    s.wait("Limits saved")
    c("the limits can be saved", True)
    s.scroll_to("Look again")
    if s.find("Turn off"):  # on by default in a development image only
        s.click("Turn off")
    s.click("Turn on")
    s.wait("Turn off")
    s.look("network-on")
    c("the network API can be turned on", s.absent("can be used only inside VaultOS", proof="Turn off"))
    s.click("Turn off")
    s.wait("can be used only inside VaultOS")
    c("the network API can be turned off", True)
    s.click("Look again")
    s.wait("No update disk is attached")
    c("Look again looks for an update disk", True)
    s.close()


def t_password(s, c):
    """Changes the admin password of the throwaway copy and changes it back."""
    old, new = steps.secret("admin-password.txt"), secrets.token_hex(9)

    def change(a, b, repeat):
        s.open("Settings", "Display")
        s.scroll_to("Change password")
        s.click("Current password")
        s.type(f"{a}\t{b}\t{repeat}")
        s.click("Change password")

    change(old, new, new + "x")
    s.wait("The new passwords are different")
    c("two different new passwords are refused", True)
    s.close()
    change("wrong password", new, new)
    time.sleep(2)
    s.look("password-wrong")
    c("a wrong current password is refused", s.absent("Password changed", proof="Your account"))
    s.close()
    change(old, new, new)
    s.wait("Password changed")
    s.close()
    s.click("admin", below=0)
    s.click("Log out")
    login(s, "admin", new)
    c("the new password works", True)
    change(new, old, old)
    s.wait("Password changed")
    c("the password was changed back", True)
    s.close()


def t_pinmessage(s, c):
    s.open("Settings", "Display")
    s.scroll_to("Change PIN")
    s.click("Change PIN")
    s.wait("Change the PIN")
    s.look("change-pin")
    c("Change PIN explains that a restart is needed", True)
    s.click("Not now")
    s.gone("Change the PIN")
    s.close()


def t_chatlist(s, c):
    """Needs a saved chat: runs after `chat`."""
    s.open("Chat", "New chat")
    title = "What is 17 times 23"
    for button in ("No", "Yes"):
        w = s.wait(title)
        s.q.move(w["x"] + 5, w["y"] + w["h"] / 2)  # the button appears under the pointer
        s.click("Delete", row=w["y"] + w["h"] / 2)
        ask = s.wait("Delete?")
        s.click(button, row=ask["y"] + ask["h"] / 2)
        s.gone("Delete?")
        if button == "No":
            c("Delete asks first, and No keeps the chat", bool(s.wait(title)))
    c("Yes deletes the chat", s.absent(title, proof="New chat"))
    s.close()


def t_retry(s, c):
    """The limit is set to one question a minute, so that the second one is really refused."""
    def limit(n):
        s.open("Settings", "Display")
        w = s.scroll_to("Questions per minute")
        y = w["y"] + w["h"] / 2
        s.q.move(w["x"] + w["w"] + 30, y)  # the field right of the words
        s.q.button(True)
        s.q.button(False)
        time.sleep(0.3)
        s.key("ctrl+a")
        s.type(n)
        s.click("Save", row=y)
        s.wait("Limits saved")
        s.close()

    limit("1")
    try:
        s.open("Chat", "New chat")
        s.click("Message")
        s.type("Say yes.\n")
        s.wait("tokens/s", 60)
        s.type("What is 12 times 12? Number only.\n")
        s.wait("Try again", 30)
        s.look("chat-limit")
        c("a question over the limit is refused, with a reason", s.absent("144", proof="Try again"), next((w["t"] for w in s.words if "limit" in w["t"].lower() or "429" in w["t"]), ""))
        time.sleep(62)  # until the minute is over
        s.click("Try again")
        s.wait("144", 60)
        s.look("chat-tried-again")
        c("Try again repeats the question, and it is answered", s.absent("Try again", proof="144"))
    finally:
        s.close()
        limit("20")  # the value of a new VaultOS


def t_windows(s, c):
    """Moves, enlarges, shrinks, hides and closes a window with the mouse."""
    def drag(x1, y1, x2, y2):
        s.q.move(x1, y1)
        s.q.button(True)
        for i in range(1, 21):  # like a hand: many small steps
            s.q.move(x1 + (x2 - x1) * i / 20, y1 + (y2 - y1) * i / 20)
        s.q.button(False)
        s.q.move(960, 900)
        time.sleep(0.6)
        s.look()

    def press(x, y):
        s.q.move(x, y)
        s.q.button(True)
        s.q.button(False)
        s.q.move(960, 900)
        time.sleep(0.8)
        s.look()

    def title():  # in the frame, not in the dock
        w = next((w for w in s.words if same("System monitor", w["t"]) and w["y"] < 900), None)
        if not w:
            raise Missing("the title of the window is not on screen")
        return {"x": w["x"] + w["w"], "y": w["y"]}  # the end of the title: the reader sometimes adds the icon in front of it

    s.open("System monitor", "Process")
    a = title()
    drag(a["x"] + 100, a["y"] + 8, a["x"] - 20, a["y"] + 68)
    b = title()
    c("a window moves with the mouse", abs(b["x"] - a["x"] + 120) < 12 and abs(b["y"] - a["y"] - 60) < 12, f"by {b['x'] - a['x']}, {b['y'] - a['y']}")
    s.key("ctrl+q")
    s.gone("Process")
    # The three buttons are icons without text. The title ends 95 points right of the frame's left edge, and the frame is as wide as the app plus 2.
    s.open("Console", "Type a command")
    frame = next(w for w in s.words if same("Console", w["t"]) and w["y"] < 900)
    end = frame["x"] + frame["w"]
    right, y = end - 95 + 902, frame["y"] + 8
    press(right - 57, y)
    s.look("window-large")
    big = next(w for w in s.words if same("Console", w["t"]) and w["y"] < 900)
    c("Maximise fills the desktop", big["x"] < 80 and big["y"] < 80, f"title at {big['x']}, {big['y']}")
    press(1920 - 57, big["y"] + 8)
    back = next(w for w in s.words if same("Console", w["t"]) and w["y"] < 900)
    c("Maximise again gives the old size", abs(back["x"] + back["w"] - end) < 6 and abs(back["y"] - frame["y"]) < 6)
    press(right - 91, y)
    c("Minimise hides the window", s.absent("Type a command", proof="LLM ready"))
    s.click("Console", last=True, below=950)
    s.wait("Type a command")
    press(right - 23, y)
    s.gone("Type a command")
    c("Close ends the app", s.absent("Type a command", proof="LLM ready"))


def t_logfilter(s, c):
    s.open("Activity", "Search the log")
    s.wait("Logged in")
    s.click("Serious and above")
    s.gone("Logged in")
    c("the filter hides harmless entries", s.absent("Logged in", proof="Serious and above"))
    s.click("Everything")
    s.wait("Logged in")
    s.click("Refresh")
    s.wait("Logged in")
    c("Everything and Refresh show them again", True)
    s.close()


TESTS = {"chat": t_chat, "chatlist": t_chatlist, "shortcuts": t_shortcuts, "accounts": t_accounts, "windows": t_windows, "logfilter": t_logfilter, "retry": t_retry, "password": t_password, "pinmessage": t_pinmessage, "security": t_security, "attacklab": t_attacklab, "activity": t_activity, "monitor": t_monitor,
         "console": t_console, "settings": t_settings, "lock": t_lock, "user": t_user}


def main(parts):
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True, mode=0o700)
    rows = []

    def check(what, ok, detail=""):
        rows.append((bool(ok), what, detail))
        print(("PASS  " if ok else "FAIL  ") + what + (f"   [{detail}]" if detail else ""), flush=True)

    d = vm.make_copy("desktop-test")
    machine = vm.start(d, "VaultOS - TEST COPY - desktop")
    try:
        con = vm.Console(d)
        if not vm.wait_for(lambda: "state: LOCKED" in vm.console_text(d), 90):
            raise vm.Problem("the copy did not start in the state LOCKED")
        time.sleep(3)
        s = Desktop(d)
        s.wait("Enter your PIN", 60)
        s.look("pin")
        s.type(steps.secret("test-pin.txt"))
        s.key("ret")
        login(s, "admin", steps.secret("admin-password.txt"))
        check("PIN and login through the screen", True)
        for name in parts or TESTS:
            try:
                TESTS[name](s, check)
            except (Missing, TypeError) as e:
                s.look("failed-" + name)
                check(f"{name}: did not finish", False, str(e))
                back_to_desktop(s)
        try:
            s.click("admin", below=0)
            s.click("Shut down")
            check("Shut down in the menu switches the machine off", vm.wait_for(lambda: machine.poll() is not None, 60))
        except Missing as e:
            check("shut down through the menu", False, str(e))
        con.close()
        if machine.poll() is not None:
            machine = vm.start(d, "VaultOS - TEST COPY - desktop")
            con = vm.Console(d)
            vm.wait_for(lambda: re.search(r"state: LOCK\w+", vm.console_text(d)), 90)
            t = vm.console_text(d)
            check("the next start is a normal one", "state: LOCKED" in t and "LOCKDOWN" not in t)
            con.close()
    finally:
        if machine.poll() is None:
            machine.terminate()
            machine.wait(20)
        for f in ("now.png", "now.bmp"):
            (OUT / f).unlink(missing_ok=True)
    bad = [r for r in rows if not r[0]]
    (OUT / "report.txt").write_text("\n".join(("PASS  " if o else "FAIL  ") + w + (f"   [{x}]" if x else "") for o, w, x in rows) + "\n")
    print(f"\n{len(rows) - len(bad)} of {len(rows)} checks passed. Pictures: {OUT}")
    return 1 if bad else 0


if __name__ == "__main__":
    if set(sys.argv[1:]) - set(TESTS):
        sys.exit(__doc__)
    try:
        sys.exit(main(sys.argv[1:]))
    except vm.Problem as e:
        sys.exit(f"desktop_test: {e}")
