import QtQuick
import QtTest
import ".." as Lab
import "../attacks.js" as A

TestCase {
    id: t
    name: "AttackLab"
    when: windowShown
    width: 1100; height: 760
    visible: true
    property var app
    property var answer        // function(method, path, body) -> [status, body]
    QtObject {
        id: fake
        function get(p, cb) { var r = t.answer("GET", p, null); cb(r[0], r[1]) }
        function post(p, b, cb) { var r = t.answer("POST", p, b); cb(r[0], r[1]) }
    }
    Component { id: comp; Lab.Main { width: 1100; height: 760; backend: fake; role: "user" } }
    function make(role, f) { answer = f; app = createTemporaryObject(comp, t, { role: role }); verify(app); waitForRendering(app) }
    function el(n) { var x = findChild(app, n); verify(x, n); return x }
    function strict(m, p) { return p.indexOf("/api/admin/") === 0 ? [403, {}] : p === "/api/chat" ? [400, {}] : [404, {}] }

    function test_admin_probe_blocked_and_succeeded() {
        make("user", strict)
        mouseClick(el("attack-admin")); mouseClick(el("run"))
        compare(el("result").text, "✓ Blocked")
        compare(app.result.lines.length, 4)
        answer = function (m, p) { return p === "/api/admin/audit" ? [200, {}] : strict(m, p) }
        mouseClick(el("run"))
        compare(el("result").text, "✕ Attack succeeded")
    }
    function test_no_answer_is_unclear() {
        make("user", function () { return [0, null] })
        app.selected = 2
        app.run()
        compare(app.result.result, "Could not confirm")
        compare(A.judgeProbes([]), "Could not confirm")
    }
    function test_selftest_verdict() {
        compare(A.judgeSelftest(200, { passed: 25, failed: 0 }), "Blocked")
        compare(A.judgeSelftest(200, { passed: 24, failed: 1 }), "Attack succeeded")
        compare(A.judgeSelftest(200, { passed: 0, failed: 0 }), "Could not confirm")
        compare(A.judgeSelftest(200, { passed: 25, failed: 0, probe_error: "exit status 1" }), "Could not confirm")
        compare(A.judgeSelftest(200, { passed: 24, failed: 1, probe_error: "exit status 1" }), "Attack succeeded")
        compare(A.judgeSelftest(200, { output: "PASSED" }), "Could not confirm")
        compare(A.judgeSelftest(500, { passed: 25, failed: 0 }), "Could not confirm")
    }
    function test_roles() {
        make("user", strict)
        verify(!el("run").enabled); verify(el("why").visible)
        app.run()
        compare(app.result, null)
        make("admin", function (m, p) { return p === "/api/admin/selftest/sandbox" ? [200, { output: "open /dev/tpm0: blocked\n", passed: 25, failed: 0 }] : [404, {}] })
        mouseClick(el("run"))
        compare(app.result.result, "Blocked")
        app.selected = 1
        verify(!app.allowed)
    }
    function test_outside_results_need_verification() {
        var r = { number: 4, title: "Change the operating system", result: "Blocked", date: "2026-12-30", release: "0.1.0", verified: true }
        make("user", function (m, p) { return p === "/api/attack-results" ? [200, { results: [r, Object.assign({}, r, { verified: false })] }] : strict(m, p) })
        compare(app.outside.length, 1)
        compare(el("outsideNotice").text, "Hidden because they could not be verified: 1")
        app.selected = 1; app.run()
        waitForRendering(app)
        grabImage(app).save("build/attacklab.png")
    }
    function test_not_supported_is_said() {
        make("user", strict)
        compare(el("outsideNotice").text, "This release cannot import outside results yet.")
    }
}
