import QtQuick
import QtTest
import ".." as Activity
import "../words.js" as Words
TestCase {
    id: t
    name: "Activity"; when: windowShown; width: 1000; height: 700; visible: true
    property var app
    property var reply
    QtObject { id: fake; function get(p, cb) { cb(t.reply[0], t.reply[1]) } }
    Component { id: comp; Activity.Main { width: 1000; height: 700; backend: fake } }
    function rec(s, l, e, a) { return { seq: s, level: l, event: e, actor: a, time: "2026-12-30T01:02:03.4Z", detail: "d" + s } }
    function make(r) { reply = r; app = createTemporaryObject(comp, t); verify(app); waitForRendering(app) }
    function el(n) { var x = findChild(app, n); verify(x, n); return x }
    function test_list_and_filters() {
        make([200, { chain: "intact", records: [rec(1, 0, "login", "ana"), rec(2, 1, "login failed", "bob"), rec(3, 2, "level 2 lockdown", "vinit"), rec(4, 0, "new <b>event</b>", "x")] }])
        compare(app.chain.status, "ok")
        compare(app.shown.length, 4); compare(app.shown[0].seq, 4)
        mouseClick(el("level1")); compare(app.shown.length, 2)
        mouseClick(el("level2")); compare(app.shown.length, 1)
        mouseClick(el("level0")); el("search").text = "LOGGED IN"; compare(app.shown.length, 1)
        el("search").text = ""; waitForRendering(app); grabImage(app).save("build/activity.png")
        compare(Words.say("new <b>event</b>"), "new <b>event</b>"); compare(Words.say("toString"), "toString")
    }
    function test_chain_words() {
        compare(Words.chain({ ok: true, checked: 5 }).status, "ok")
        compare(Words.chain({ ok: false, broken_at: 7 }).text, "The log was changed at entry 7")
        compare(Words.chain({ ok: false, checked: 0, detail: "audit log not open" }).status, "unknown")
        compare(Words.chain("audit chain broken at record 3").status, "bad")
        for (var c of [null, undefined, "", "audit log not open", {}, { ok: "yes" }]) compare(Words.chain(c).status, "unknown")
    }
    function test_failure_clears_the_list() {
        make([200, { chain: "intact", records: [rec(1, 0, "login", "a")] }])
        reply = [403, { error: "admin only" }]
        mouseClick(el("refresh"))
        compare(app.records.length, 0); compare(app.chain.status, "unknown"); compare(el("notice").text, "admin only (403)")
    }
}
