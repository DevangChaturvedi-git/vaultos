import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI

Item {
    id: root
    property var backend: Backend
    property var info: null           // the last good answer, or null
    property bool waiting: false
    property string notice: ""
    readonly property bool hasMemory: info !== null && info.memory_mb !== undefined && info.memory_mb.total > 0
    readonly property var processes: info && Array.isArray(info.processes) ? info.processes.slice().sort(function (a, b) { return b.cpu - a.cpu }) : []
    readonly property var meters: {
        var m = []
        if (hasMemory) m.push(meter("Memory", info.memory_mb.total - info.memory_mb.available, info.memory_mb.total))
        if (info && Array.isArray(info.disk)) info.disk.forEach(function (d) { if (d.total_mb > 0) { var x = meter("Disk: " + d.name, d.used_mb, d.total_mb); x.fixed = d.fixed === true; m.push(x) } })
        if (info && Array.isArray(info.cpu)) info.cpu.forEach(function (c, i) { m.push({ name: "CPU " + (i + 1), part: c / 100, text: Math.round(c) + "%" }) })
        return m
    }

    function meter(name, used, total) { return { name: name, part: used / total, text: Math.round(used) + " of " + Math.round(total) + " MB" } }

    Component.onCompleted: refresh()
    Timer { interval: 2000; repeat: true; running: true; onTriggered: root.refresh() }

    function refresh() {
        if (waiting) return
        waiting = true
        backend.get("/api/system", function (status, body) {
            waiting = false
            var ok = status === 200 && body
            info = ok ? body : null
            notice = ok ? "" : "Could not confirm: " + (body && body.error ? body.error : "the system did not answer") + " (" + status + ")"
        })
    }

    Rectangle { anchors.fill: parent; color: Theme.bg }
    ColumnLayout {
        anchors { fill: parent; margins: 20 }
        spacing: 12
        PlainText { objectName: "notice"; visible: text !== ""; text: root.notice; color: Theme.unknown; font.pixelSize: Theme.fontBody; wrapMode: Text.Wrap; Layout.fillWidth: true }
        GridLayout {
            Layout.fillWidth: true
            columns: 2
            columnSpacing: 24; rowSpacing: 10
            Repeater {
                model: root.meters
                ColumnLayout {
                    id: m
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    spacing: 4
                    RowLayout {
                        PlainText { text: m.modelData.name; color: Theme.text; font.pixelSize: Theme.fontSmall; elide: Text.ElideRight; Layout.fillWidth: true }
                        PlainText { text: m.modelData.text; color: Theme.muted; font.pixelSize: Theme.fontSmall }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: 8; radius: 4; color: Theme.surface
                        Rectangle { width: parent.width * Math.max(0, Math.min(1, m.modelData.part)); height: parent.height; radius: 4
                            color: m.modelData.part > 0.9 && !m.modelData.fixed ? Theme.warn : Theme.accent }
                    }
                }
            }
        }
        component Cell: PlainText { color: Theme.text; font.pixelSize: Theme.fontSmall; elide: Text.ElideRight }
        component Row5: RowLayout {
            property var cells: []
            property color ink: Theme.text
            Cell { text: parent.cells[0]; color: parent.ink; Layout.fillWidth: true }
            Cell { text: parent.cells[1]; color: parent.ink; Layout.preferredWidth: 120 }
            Cell { text: parent.cells[2]; color: parent.ink; Layout.preferredWidth: 70; horizontalAlignment: Text.AlignRight }
            Cell { text: parent.cells[3]; color: parent.ink; Layout.preferredWidth: 70; horizontalAlignment: Text.AlignRight }
            Cell { text: parent.cells[4]; color: parent.ink; Layout.preferredWidth: 90; horizontalAlignment: Text.AlignRight }
        }
        Row5 { visible: root.processes.length > 0; Layout.fillWidth: true; Layout.rightMargin: 12; ink: Theme.muted; cells: ["Process", "User", "ID", "CPU", "Memory"] }
        ListView {
            objectName: "processes"
            Layout.fillWidth: true; Layout.fillHeight: true
            clip: true
            spacing: 6
            model: root.processes
            ScrollBar.vertical: ScrollBar { }
            delegate: Row5 {
                required property var modelData
                width: ListView.view.width - 12
                cells: [modelData.name === "llama-server" ? "llama-server (the LLM)" : String(modelData.name), String(modelData.user), String(modelData.pid),
                        Number(modelData.cpu).toFixed(1) + "%", Math.round(modelData.rss_mb) + " MB"]
            }
        }
    }
}
