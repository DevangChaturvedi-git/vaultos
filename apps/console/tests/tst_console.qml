import QtQuick
import QtTest
import ".." as Con
TestCase {
    id: t
    name: "Console"; when: windowShown; width: 900; height: 600; visible: true
    property var app
    property var sent
    QtObject { id: fake; function post(p, b, cb) { t.sent.push([p, b, cb]) } }
    Component { id: comp; Con.Main { width: 900; height: 600; backend: fake } }
    function init() { sent = []; app = createTemporaryObject(comp, t); verify(app); waitForRendering(app) }
    function type(s) { findChild(app, "input").text = s; findChild(app, "input").forceActiveFocus(); keyClick(Qt.Key_Return) }
    function last() { var m = findChild(app, "out").model; return m.get(m.count - 1).line }
    function test_only_fixed_commands_are_sent() {
        for (var bad of ["ls", "status; reboot", "sh -c id", "STATUS", "wipe", "tpm-test"]) type(bad)
        compare(sent.length, 0)
        verify(last().indexOf("no shell") > 0)
        type("status"); type("state")
        compare(sent.length, 1)                       // one at a time
        compare(JSON.stringify(sent[0].slice(0, 2)), '["/api/admin/console",{"cmd":"status"}]')
        sent[0][2](200, { output: "a\nb" }); compare(last(), "b")
    }
    function test_error_and_limit() {
        compare(app.readable('{"slot":"a","reason":"","disk":"x is active.\\n  type: LUKS2\\n","llm":{"pid":490},"checks":[{"ok":true}]}'),
                "slot: a\nreason: none\ndisk:\n  x is active.\n  type: LUKS2\nllm:\n  pid: 490\nchecks:\n  -\n    ok: true")
        compare(app.readable("not json {"), "not json {"); compare(app.readable("42"), "42")
        type("health"); sent[0][2](403, { error: "admin only" }); compare(last(), "error: admin only (403)")
        app.maxLines = 10; type("health"); sent[1][2](200, { output: "x\n".repeat(50) + "end" })
        compare(findChild(app, "out").model.count, 10); compare(last(), "end")
        type("help"); waitForRendering(app); grabImage(app).save("build/console.png")
    }
}
