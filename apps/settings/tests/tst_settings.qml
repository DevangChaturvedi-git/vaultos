import QtQuick
import QtTest
import ".." as Settings
TestCase {
    id: t
    name: "Settings"; when: windowShown; width: 900; height: 1300; visible: true
    property var app
    property var log
    property var over          // "METHOD path" -> [status, body]
    readonly property var normal: ({
        "GET /api/me/prefs": [200, { dark: true, scale: 1 }],
        "GET /api/admin/users": [200, [{ name: "ana", role: "admin", locked_until: "0001-01-01T00:00:00Z" }, { name: "bob", role: "user", locked_until: "2999-01-01T00:00:00Z" }]],
        "GET /api/admin/limits": [200, { req_per_minute: 20, daily_tokens: 20000, max_answer_tokens: 512, context: 4096 }],
        "GET /api/admin/network-api": [200, { enabled: false }], "GET /api/admin/update": [200, { available: null }], "GET /api/admin/status": [200, { version: "0.1.0" }] })
    QtObject {
        id: fake
        function call(m, p, b, cb) { t.log.push([m + " " + p, JSON.stringify(b)]); var r = t.over[m + " " + p] || t.normal[m + " " + p] || [200, { ok: true }]; cb(r[0], r[1]) }
        function get(p, cb) { call("GET", p, null, cb) }
        function del(p, cb) { call("DELETE", p, null, cb) }
        function post(p, b, cb) { call("POST", p, b, cb) }
        function put(p, b, cb) { call("PUT", p, b, cb) }
    }
    Component { id: comp; Settings.Main { width: 900; height: 1300; backend: fake; user: "ana" } }
    function make(role, o) { log = []; over = o || {}; app = createTemporaryObject(comp, t, { role: role }); verify(app); waitForRendering(app) }
    function el(n) { var x = findChild(app, n); verify(x, n); return x }
    function last(m) { return log.filter(function (l) { return l[0].indexOf(m) === 0 }).pop() }

    function test_normal_user_never_asks_for_admin_data() {
        make("user")
        verify(!el("adminPart").visible); verify(!el("changePin").visible)
        compare(log.filter(function (l) { return l[0].indexOf("admin") > 0 }).length, 0)
    }
    function test_password() {
        make("user")
        el("old").text = "old password 1"; el("new").text = "new password 12"; el("repeat").text = "different"
        mouseClick(el("changePassword"))
        compare(el("message").text, "The new passwords are different"); compare(last("POST"), undefined)
        el("repeat").text = "new password 12"
        compare(el("new").echoMode, TextInput.Password)
        mouseClick(el("changePassword"))
        compare(last("POST")[1], '{"old":"old password 1","new":"new password 12"}')
        compare(el("old").text + el("new").text + el("repeat").text, "")
        compare(el("message").text, "Password changed")
    }
    function test_refused_change_is_not_shown_as_saved() {
        make("admin", { "PUT /api/me/prefs": [500, null], "PUT /api/admin/network-api": [403, { error: "admin only" }] })
        mouseClick(el("pref-Light"))
        compare(app.prefs.dark, true); compare(el("message").text, "Not changed (500)")
        mouseClick(el("network"))
        compare(app.network, false); compare(el("message").text, "admin only (403)")
    }
    function test_accounts_and_limits() {
        make("admin")
        mouseClick(el("delete-bob")); compare(last("DELETE"), undefined)
        waitForRendering(app)
        mouseClick(el("delete-bob")); compare(last("DELETE")[0], "DELETE /api/admin/users/bob")
        verify(!el("delete-ana").visible)
        el("userName").text = "eve"; el("userPassword").text = "a long password"
        mouseClick(el("addUser"))
        compare(last("POST")[1], '{"name":"eve","password":"a long password","role":"user"}')
        compare(el("userPassword").text, "")
        el("perMinute").text = "0"; verify(!el("saveLimits").enabled)
        el("perMinute").text = "121"; verify(!el("saveLimits").enabled)
        el("perMinute").text = "10"; mouseClick(el("saveLimits"))
        compare(last("PUT")[1], '{"req_per_minute":10,"daily_tokens":20000,"max_answer_tokens":512,"context":4096}')
        waitForRendering(app); grabImage(app).save("build/settings.png")
    }
    function test_update_disk() {
        make("admin")
        compare(el("updateText").text, "No update disk is attached."); verify(!el("install").visible)
        over = { "GET /api/admin/update": [200, { available: { version: "0.1.0", version_code: 1, newer: false } }] }
        app.loadUpdate(); verify(!el("install").visible)
        over = { "GET /api/admin/update": [400, { error: "update signature is not valid" }] }
        app.loadUpdate(); compare(el("updateText").text, "The attached update cannot be used: update signature is not valid"); verify(!el("install").visible)
        over = { "GET /api/admin/update": [200, { available: { version: "0.2.0", version_code: 2, newer: true } }], "POST /api/admin/update/install": [400, { error: "no" }] }
        app.loadUpdate(); verify(el("install").visible)
        app.installUpdate(); compare(el("message").text, "no (400)")
    }
    function test_unknown_is_said() {
        make("admin", { "GET /api/admin/network-api": [404, null], "GET /api/admin/status": [500, null], "GET /api/me/prefs": [404, null] })
        compare(el("networkText").text, "Could not confirm whether it is on."); verify(!el("network").enabled)
        compare(el("release").text, "VaultOS release: Could not confirm")
        compare(app.prefs, null)
    }
}
