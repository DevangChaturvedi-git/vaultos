import QtQuick
import QtTest
import ".." as Security
import "../items.js" as Items

TestCase {
    id: t
    name: "SecurityCentre"
    when: windowShown
    width: 1000; height: 700
    visible: true
    property var app
    property var reply
    property var held
    QtObject { id: fake; function get(path, cb) { if (path !== "/api/security") throw path; if (t.held) t.held.push(cb); else cb(t.reply[0], t.reply[1]) } }
    Component { id: comp; Security.Main { width: 1000; height: 700; backend: fake } }

    function good() {
        return { checked: "2026-12-30T01:00:00Z", items: Items.ITEMS.map(function (i) { return { id: i.id, state: "ok", detail: "d", evidence: "e " + i.id } }) }
    }
    function make(r) { reply = r; held = null; app = createTemporaryObject(comp, t); verify(app); waitForRendering(app) }
    function el(n) { var x = findChild(app, n); verify(x, n); return x }

    function test_all_ok() {
        make([200, good()])
        compare(app.unproved, 0)
        compare(el("summary").text, "All 9 checks are OK")
        app.selected = 4
        compare(app.item.evidence, "e tpm")
        grabImage(app).save("build/security.png")
    }
    function test_never_green_without_proof() {
        var b = good()
        b.items[0].state = "fine"        // not a known state
        delete b.items[1].evidence
        b.items.splice(2, 1)             // missing
        make([200, b])
        for (var i = 0; i < 3; i++) compare(app.rows[i].status, "unknown")
        compare(app.unproved, 3)
        for (var bad of [null, {}, { items: "x" }, { items: [null] }])
            compare(Items.rows(bad).filter(function (r) { return r.status !== "unknown" }).length, 0)
    }
    function test_failure_clears_old_result() {
        make([200, good()])
        reply = [500, { error: "status unavailable" }]
        mouseClick(el("refresh"))
        compare(app.unproved, 9)
        compare(el("notice").text, "status unavailable (500)")
        reply = [200, good()]
        app.refresh()
        compare(app.unproved, 0); compare(el("notice").text, "")
    }
    function test_one_request_at_a_time() {
        make([200, good()])
        held = []
        app.refresh(); app.refresh()
        compare(held.length, 1)
        verify(!el("refresh").enabled)
    }
}
