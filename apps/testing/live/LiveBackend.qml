import QtQuick
// The same functions as VaultOS's Backend, over plain HTTP to the test server.
QtObject {
    property string who: "ana"
    property string base: "http://127.0.0.1:18080"
    function call(method, path, body, cb) {
        var x = new XMLHttpRequest()
        x.onreadystatechange = function () {
            if (x.readyState !== XMLHttpRequest.DONE) return
            var b = null
            try { b = JSON.parse(x.responseText) } catch (e) { }
            cb(x.status, b)
        }
        x.open(method, base + path)
        x.setRequestHeader("X-VaultOS", "1"); x.setRequestHeader("X-Test-Session", who); x.setRequestHeader("Content-Type", "application/json")
        x.send(body === null ? undefined : JSON.stringify(body))
    }
    function get(p, cb) { call("GET", p, null, cb) }
    function del(p, cb) { call("DELETE", p, null, cb) }
    function post(p, b, cb) { call("POST", p, b, cb) }
    function put(p, b, cb) { call("PUT", p, b, cb) }
    function stream(path, body, ev, end) {
        var x = new XMLHttpRequest(), seen = 0, over = false
        x.onreadystatechange = function () {
            if (over || x.readyState < XMLHttpRequest.LOADING) return
            var t = x.responseText, cut = t.lastIndexOf("\n\n")
            if (x.status === 200 && cut >= seen) {
                t.slice(seen, cut).split("\n\n").forEach(function (l) { if (!over && l.indexOf("data: ") === 0) ev(JSON.parse(l.slice(6))) })
                seen = cut + 2
            }
            if (x.readyState === XMLHttpRequest.DONE && !over) {
                over = true
                var err = ""
                if (x.status !== 200) try { err = JSON.parse(t).error } catch (e) { }
                end(x.status, err)
            }
        }
        x.open("POST", base + path)
        x.setRequestHeader("X-VaultOS", "1"); x.setRequestHeader("X-Test-Session", who); x.setRequestHeader("Content-Type", "application/json")
        x.send(JSON.stringify(body))
        return { cancel: function () { over = true; x.abort() } }
    }
}
