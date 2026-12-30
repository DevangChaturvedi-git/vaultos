import QtQuick
import QtTest
import ".." as Monitor
TestCase {
    id: t
    name: "Monitor"; when: windowShown; width: 900; height: 680; visible: true
    property var app
    property var reply
    QtObject { id: fake; function get(p, cb) { cb(t.reply[0], t.reply[1]) } }
    Component { id: comp; Monitor.Main { width: 900; height: 680; backend: fake } }
    function make(r) { reply = r; app = createTemporaryObject(comp, t); verify(app); waitForRendering(app) }
    function test_real_values() {
        make([200, { cpu: [12.4, 95], memory_mb: { total: 6000, available: 2000 }, disk: [{ name: "data", used_mb: 100, total_mb: 4000 }],
            processes: [{ pid: 1, name: "vinit", user: "root", cpu: 0.1, rss_mb: 20 }, { pid: 90, name: "llama-server", user: "llm", cpu: 390, rss_mb: 3600 }] }])
        compare(app.meters.length, 4)
        compare(app.meters[0].text, "4000 of 6000 MB")
        compare(app.processes[0].name, "llama-server")
        compare(app.info.processes[0].pid, 1)
        waitForRendering(app); grabImage(app).save("build/monitor.png")
    }
    function test_missing_parts_and_failure() {
        make([200, {}]); compare(app.meters.length, 0); compare(app.processes.length, 0)
        reply = [200, { cpu: [5] }]; app.refresh(); compare(app.meters.length, 1)
        reply = [500, null]; app.refresh(); compare(app.meters.length, 0)
        compare(findChild(app, "notice").text, "Could not confirm: the system did not answer (500)")
    }
}
