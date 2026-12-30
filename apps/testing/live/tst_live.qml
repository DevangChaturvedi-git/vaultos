import QtQuick
import QtTest
import "../../chat" as Chat
import "../../security" as Security
import "../../attacklab" as Lab
import "../../activity" as Activity
import "../../monitor" as Monitor
import "../../settings" as Settings
import "../../console" as Con

// Every app against the real gateway and control socket code. Started by live.sh.
TestCase {
    id: t
    name: "Live"; when: windowShown; width: 1000; height: 1300; visible: true
    LiveBackend { id: asAdmin; who: "ana" }
    LiveBackend { id: asUser; who: "bob" }
    Component { id: chat; Chat.Main { width: 1000; height: 700; backend: asUser } }
    Component { id: security; Security.Main { width: 1000; height: 700; backend: asUser } }
    Component { id: lab; Lab.Main { width: 1000; height: 700 } }
    Component { id: activity; Activity.Main { width: 1000; height: 700; backend: asAdmin } }
    Component { id: monitor; Monitor.Main { width: 900; height: 680; backend: asUser } }
    Component { id: settings; Settings.Main { width: 900; height: 1300; backend: asAdmin; user: "ana"; role: "admin" } }
    Component { id: con; Con.Main { width: 900; height: 600; backend: asAdmin } }
    function make(c, p) { var a = createTemporaryObject(c, t, p || {}); verify(a); waitForRendering(a); return a }
    function el(a, n) { var x = findChild(a, n); verify(x, n); return x }

    function test_chat() {
        var a = make(chat)
        tryCompare(a, "historyNotice", "No saved chats")
        el(a, "input").text = "first question"; mouseClick(el(a, "send"))
        tryVerify(function () { return a.speed !== "" || a.notice !== "" })
        compare(a.notice, "")
        compare(a.speed, "20 tokens, 0.5 tokens/s")
        var id = a.chatId; verify(id)
        verify(el(a, "messages").model.get(1).content.indexOf("This is a test answer") === 0)
        el(a, "input").text = "second question"; mouseClick(el(a, "send"))
        tryVerify(function () { return el(a, "messages").model.get(3).content.length + a.pending.length > 6 })
        mouseClick(el(a, "send"))                        // Stop
        compare(a.busy, false); compare(a.chatId, id)
        wait(1200)                                       // QML's test client may close the connection late
        a.openChat(id)
        tryVerify(function () { return el(a, "messages").model.count === 4 })
        compare(el(a, "messages").model.get(2).content, "second question")
        a.deleteChat(id)
        tryCompare(a, "historyNotice", "No saved chats")
    }
    function test_security_shows_no_false_ok() {
        var a = make(security)
        tryVerify(function () { return a.rows && a.rows.length === 9 && a.rows[0].checked !== "Not checked" })
        for (var r of a.rows) {
            verify(r.evidence !== "None", r.itemId)
            if (r.itemId !== "network_api") verify(r.status !== "ok", r.itemId + " " + r.evidence)
        }
    }
    function test_attack_lab() {
        var a = make(lab, { backend: asUser, role: "user" })
        for (var i = 0; i < 3; i++) {
            a.selected = i
            if (!a.allowed) continue
            a.run()
            tryVerify(function () { return a.running === "" && a.result !== null })
            compare(a.result.result, "Blocked", JSON.stringify(a.result.lines))
        }
        a = make(lab, { backend: asAdmin, role: "admin" })
        a.selected = 0; a.run()
        tryVerify(function () { return a.running === "" && a.result !== null }, 35000)
        compare(a.result.result, "Could not confirm")    // there is no LLM sandbox here
    }
    function test_activity() {
        var a = make(activity)
        tryVerify(function () { return a.records.length >= 3 })
        compare(a.chain.status, "unknown", a.chain.text) // the log is not open in this setup
    }
    function test_monitor() {
        var a = make(monitor)
        tryVerify(function () { return a.info !== null })
        verify(a.hasMemory); verify(a.processes.length > 0); verify(a.meters.length >= 2)
        compare(a.notice, "")
    }
    function test_console() {
        var a = make(con), out = el(a, "out").model
        for (var c of a.commands) {
            if (c === "sandbox-test") continue
            var before = out.count
            el(a, "input").text = c; a.run()
            tryVerify(function () { return !a.busy && out.count > before + 1 })
            for (var i = before; i < out.count; i++) verify(out.get(i).line.indexOf("unknown command") < 0 && out.get(i).line.indexOf("(400)") < 0, c)
        }
    }
    function test_settings() {
        var a = make(settings)
        tryVerify(function () { return a.prefs !== null && a.limits !== null && a.users.length === 2 })
        a.setPrefs({ scale: 1.25 }); tryCompare(a, "message", "Saved"); compare(a.prefs.scale, 1.25)
        el(a, "perMinute").text = "30"; a.saveLimits(); tryCompare(a, "message", "Limits saved")
        tryVerify(function () { return a.limits && a.limits.req_per_minute === 30 })
        el(a, "userName").text = "eve"; el(a, "userPassword").text = "a long password"
        a.addUser(); tryCompare(a, "message", "Account created"); tryVerify(function () { return a.users.length === 3 })
        a.userAction("eve", "disable"); tryCompare(a, "message", "Account updated")
        tryVerify(function () { return a.users.some(function (u) { return u.name === "eve" && u.disabled }) })
        a.deleteUser("eve"); tryCompare(a, "message", "Account deleted"); tryVerify(function () { return a.users.length === 2 })
        a.deleteUser("ana"); tryVerify(function () { return a.failed })
        el(a, "old").text = "wrong password!"; el(a, "new").text = "another password"; el(a, "repeat").text = "another password"
        a.changePassword(); tryCompare(a, "message", "the old password is wrong (403)")
        el(a, "old").text = "live test password"; el(a, "new").text = "another password"; el(a, "repeat").text = "another password"
        a.changePassword(); tryCompare(a, "message", "Password changed")
    }
}
