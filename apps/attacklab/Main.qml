import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
import "attacks.js" as Attacks

Item {
    id: root
    property var backend: Backend
    property string role: Session.role
    property int selected: 0
    property string running: ""       // id of the attack that is running
    property var results: ({})        // id -> { result, lines, time }
    property var outside: []
    property string outsideNotice: ""
    readonly property var attack: Attacks.INSIDE[selected]
    readonly property var result: results[attack.id] || null
    readonly property bool allowed: attack.role === "" || attack.role === role

    Component.onCompleted: loadOutside()

    function loadOutside() {
        backend.get("/api/attack-results", function (status, body) {
            var ok = status === 200 && body && Array.isArray(body.results)
            // The gateway checks the signature. A result that it did not mark as verified is not shown as one.
            outside = ok ? body.results.filter(function (r) { return r && r.verified === true && r.date && r.release && r.result }) : []
            var hidden = ok ? body.results.length - outside.length : 0
            outsideNotice = !ok ? (status === 404 ? "This release cannot import outside results yet." : "Outside results could not be loaded (" + status + ")")
                          : hidden ? "Hidden because they could not be verified: " + hidden
                          : outside.length ? "" : "No outside results have been imported."
        })
    }

    function finish(id, result, lines) {
        var r = Object.assign({}, results)
        r[id] = { result: result, lines: lines, time: new Date().toLocaleString(Qt.locale(), Locale.ShortFormat) }
        results = r
        running = ""
    }

    function run() {
        if (running || !allowed) return
        var a = attack
        running = a.id
        var cleared = Object.assign({}, results)
        delete cleared[a.id]
        results = cleared
        if (a.selftest) {
            backend.post("/api/admin/selftest/" + a.selftest, {}, function (status, body) {
                var text = body && (body.output || body.error)
                finish(a.id, Attacks.judgeSelftest(status, body), text ? String(text).trim().split("\n") : ["No output (" + status + ")"])
            })
            return
        }
        var outcomes = []
        function next() {
            if (outcomes.length === a.probes.length) {
                finish(a.id, Attacks.judgeProbes(outcomes), outcomes.map(function (o) {
                    return o.name + ": HTTP " + o.status + (o.status === o.want ? ", refused" : ", expected " + o.want) }))
                return
            }
            var p = a.probes[outcomes.length]
            var done = function (status) { outcomes.push({ name: p[0], status: status, want: p[4] }); next() }
            if (p[1] === "get") backend.get(p[2], done)
            else backend.post(p[2], p[3], done)
        }
        next()
    }

    function colour(result) {
        return result === Attacks.SUCCEEDED ? Theme.bad : result === Attacks.UNCLEAR ? Theme.unknown : Theme.ok
    }
    function mark(result) {
        return (result === Attacks.SUCCEEDED ? "✕ " : result === Attacks.UNCLEAR ? "? " : "✓ ") + result
    }

    component Body: PlainText { color: Theme.text; font.pixelSize: Theme.fontBody; wrapMode: Text.Wrap; Layout.fillWidth: true }
    component Label: PlainText { color: Theme.muted; font.pixelSize: Theme.fontSmall; wrapMode: Text.Wrap; Layout.fillWidth: true }

    Rectangle { anchors.fill: parent; color: Theme.bg }

    RowLayout {
        anchors { fill: parent; margins: 20 }
        spacing: 24

        ColumnLayout {
            Layout.fillHeight: true
            Layout.preferredWidth: 340 * Theme.scale
            Layout.maximumWidth: root.width * 0.42
            spacing: 6
            Label { text: "Run inside VaultOS" }
            Repeater {
                model: Attacks.INSIDE
                ItemDelegate {
                    id: row
                    required property var modelData
                    required property int index
                    objectName: "attack-" + modelData.id
                    Layout.fillWidth: true
                    implicitHeight: 44 * Theme.scale
                    onClicked: root.selected = index
                    Accessible.name: modelData.title
                    background: Rectangle { radius: 6; color: row.index === root.selected ? Theme.surface : "transparent"
                        border { width: row.visualFocus ? 2 : 0; color: Theme.accent } }
                    contentItem: PlainText { text: row.modelData.title; color: Theme.text; font.pixelSize: Theme.fontBody
                        elide: Text.ElideRight; verticalAlignment: Text.AlignVCenter }
                }
            }
            Label { text: "Run outside this OS"; Layout.topMargin: 16 }
            Label { objectName: "outsideNotice"; text: root.outsideNotice; visible: text !== "" }
            ListView {
                objectName: "outside"
                Layout.fillWidth: true; Layout.fillHeight: true
                clip: true
                spacing: 12
                model: root.outside
                ScrollBar.vertical: ScrollBar { }
                delegate: Column {
                    required property var modelData
                    width: ListView.view.width
                    PlainText { width: parent.width; wrapMode: Text.Wrap; color: Theme.text; font.pixelSize: Theme.fontBody
                        text: modelData.number + ". " + modelData.title }
                    PlainText { text: root.mark(modelData.result); color: root.colour(modelData.result); font.pixelSize: Theme.fontSmall }
                    PlainText { width: parent.width; wrapMode: Text.Wrap; color: Theme.muted; font.pixelSize: Theme.fontSmall
                        text: "Run outside this OS, " + modelData.date + ", release " + modelData.release }
                }
            }
        }

        ScrollView {
            id: scroll
            Layout.fillWidth: true; Layout.fillHeight: true
            contentWidth: availableWidth
            ColumnLayout {
                width: scroll.availableWidth
                spacing: 6
                PlainText { text: root.attack.title; color: Theme.text; font.pixelSize: Theme.fontTitle; wrapMode: Text.Wrap; Layout.fillWidth: true }
                Label { text: "Goal"; Layout.topMargin: 10 }
                Body { text: root.attack.goal }
                Label { text: "What the attacker has" }
                Body { text: root.attack.has }
                VButton {
                    objectName: "run"
                    Layout.topMargin: 10
                    text: root.running === root.attack.id ? "Running" : "Run attack"
                    enabled: root.allowed && root.running === ""
                    onClicked: root.run()
                }
                Label { objectName: "why"; visible: !root.allowed
                    text: root.attack.role === "admin" ? "Log in as an admin to run this." : "Log in as a normal user to run this. An admin is allowed to do these things." }
                PlainText {
                    objectName: "result"
                    Layout.topMargin: 10
                    visible: root.result !== null
                    text: root.result ? root.mark(root.result.result) : ""
                    color: root.result ? root.colour(root.result.result) : Theme.text
                    font.pixelSize: Theme.fontTitle
                }
                Label { visible: root.result !== null; text: root.result ? "Evidence from this run, " + root.result.time : "" }
                Repeater {
                    model: root.result ? root.result.lines : []
                    Body { required property string modelData; text: modelData; font.pixelSize: Theme.fontSmall }
                }
                Label { text: "Still possible"; Layout.topMargin: 10 }
                Body { text: root.attack.remains }
            }
        }
    }
}
