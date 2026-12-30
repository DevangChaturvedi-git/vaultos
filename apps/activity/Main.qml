import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
import "words.js" as Words

Item {
    id: root
    property var backend: Backend
    property var records: []
    property var chain: Words.chain(null)
    property int level: 0
    property string notice: ""
    readonly property var shown: Words.filter(records, level, search.text)

    Component.onCompleted: refresh()

    function refresh() {
        backend.get("/api/admin/audit?n=300", function (status, body) {
            var ok = status === 200 && body && Array.isArray(body.records)
            chain = Words.chain(ok ? body.chain : null)
            records = ok ? body.records : []
            notice = ok ? "" : (body && body.error ? body.error : "The log could not be read") + " (" + status + ")"
        })
    }

    Rectangle { anchors.fill: parent; color: Theme.bg }
    ColumnLayout {
        anchors { fill: parent; margins: 20 }
        spacing: 12
        RowLayout {
            Layout.fillWidth: true
            spacing: 12
            VStatus { objectName: "chain"; status: root.chain.status }
            PlainText { objectName: "chainText"; text: root.chain.text; color: Theme.text; font.pixelSize: Theme.fontBody; wrapMode: Text.Wrap; Layout.fillWidth: true }
            VButton { objectName: "refresh"; text: "Refresh"; onClicked: root.refresh() }
        }
        PlainText { objectName: "notice"; visible: text !== ""; text: root.notice; color: Theme.bad; font.pixelSize: Theme.fontSmall; Layout.fillWidth: true; wrapMode: Text.Wrap }
        RowLayout {
            Layout.fillWidth: true
            Repeater {
                model: ["Everything", "Suspicious and above", "Serious and above"]
                VButton {
                    required property string modelData
                    required property int index
                    objectName: "level" + index
                    text: (root.level === index ? "✓ " : "") + modelData
                    onClicked: root.level = index
                }
            }
            VTextField { id: search; objectName: "search"; placeholderText: "Search the log"; Accessible.name: "Search the log"; Layout.fillWidth: true }
        }
        ListView {
            objectName: "list"
            Layout.fillWidth: true; Layout.fillHeight: true
            clip: true
            spacing: 10
            model: root.shown
            ScrollBar.vertical: ScrollBar { }
            PlainText { anchors.centerIn: parent; visible: root.shown.length === 0 && root.notice === ""; text: "No matching entries"; color: Theme.muted; font.pixelSize: Theme.fontBody }
            delegate: Column {
                required property var modelData
                width: ListView.view.width - 12
                PlainText { width: parent.width; wrapMode: Text.Wrap; color: Theme.text; font.pixelSize: Theme.fontBody; text: Words.say(modelData.event) }
                PlainText {
                    width: parent.width; wrapMode: Text.Wrap; font.pixelSize: Theme.fontSmall
                    color: modelData.level >= 2 ? Theme.bad : modelData.level === 1 ? Theme.warn : Theme.muted
                    text: [Words.LEVELS[modelData.level] || "Level " + modelData.level, modelData.actor, String(modelData.time).slice(0, 19).replace("T", " ") + " UTC", "entry " + modelData.seq].join(", ")
                }
                PlainText { width: parent.width; wrapMode: Text.Wrap; visible: text !== ""; color: Theme.muted; font.pixelSize: Theme.fontSmall; text: modelData.detail || "" }
            }
        }
    }
}
