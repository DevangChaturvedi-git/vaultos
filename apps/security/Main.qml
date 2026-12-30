import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
import "items.js" as Items

Item {
    id: root
    property var backend: Backend
    property var rows: Items.rows(null)
    property int selected: 0
    property string notice: ""
    property bool waiting: false
    readonly property var item: rows[selected]
    readonly property int unproved: rows.filter(function (r) { return r.status !== "ok" }).length

    Component.onCompleted: refresh()
    Timer { interval: 15000; repeat: true; running: true; onTriggered: root.refresh() }

    function refresh() {
        if (waiting) return
        waiting = true
        backend.get("/api/security", function (status, body) {
            waiting = false
            var ok = status === 200 && body
            rows = Items.rows(ok ? body : null)      // a failed check never leaves an old "OK" on screen
            notice = ok ? "" : (body && body.error ? body.error : "The security checks did not answer") + " (" + status + ")"
        })
    }

    Rectangle { anchors.fill: parent; color: Theme.bg }

    ColumnLayout {
        anchors { fill: parent; margins: 20 }
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            PlainText {
                objectName: "summary"
                text: root.unproved === 0 ? "All " + root.rows.length + " checks are OK"
                                          : root.unproved + " of " + root.rows.length + " checks need attention"
                color: Theme.text
                font.pixelSize: Theme.fontTitle
                Layout.fillWidth: true
                wrapMode: Text.Wrap
            }
            VButton { objectName: "refresh"; text: root.waiting ? "Checking" : "Check now"; enabled: !root.waiting; onClicked: root.refresh() }
        }
        PlainText {
            objectName: "notice"; text: root.notice; visible: text !== ""
            color: Theme.bad; font.pixelSize: Theme.fontSmall; wrapMode: Text.Wrap; Layout.fillWidth: true
        }

        RowLayout {
            Layout.fillWidth: true; Layout.fillHeight: true
            spacing: 20
            ListView {
                objectName: "items"
                Layout.fillWidth: true; Layout.fillHeight: true; Layout.preferredWidth: 1
                clip: true
                spacing: 2
                model: root.rows
                ScrollBar.vertical: ScrollBar { }
                delegate: ItemDelegate {
                    id: row
                    required property var modelData
                    required property int index
                    width: ListView.view.width
                    height: 46 * Theme.scale
                    Accessible.name: modelData.name + ", " + modelData.status
                    onClicked: root.selected = index
                    background: Rectangle {
                        radius: 6
                        color: row.index === root.selected ? Theme.surface : "transparent"
                        border { width: row.visualFocus ? 2 : 0; color: Theme.accent }
                    }
                    contentItem: RowLayout {
                        PlainText { text: row.modelData.name; color: Theme.text; font.pixelSize: Theme.fontBody; elide: Text.ElideRight; Layout.fillWidth: true }
                        VStatus { status: row.modelData.status }
                    }
                }
            }
            ScrollView {
                id: scroll
                Layout.fillWidth: true; Layout.fillHeight: true; Layout.preferredWidth: 1
                contentWidth: availableWidth
                ColumnLayout {
                    width: scroll.availableWidth
                    spacing: 12
                    PlainText { text: root.item.name; color: Theme.text; font.pixelSize: Theme.fontTitle }
                    VStatus { objectName: "itemStatus"; status: root.item.status }
                    Repeater {
                        model: [["What it does", root.item.about], ["Now", root.item.detail],
                                ["Evidence", root.item.evidence], ["Checked", root.item.checked]]
                        ColumnLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            spacing: 2
                            PlainText { text: parent.modelData[0]; color: Theme.muted; font.pixelSize: Theme.fontSmall }
                            PlainText {
                                text: parent.modelData[1]; color: Theme.text; font.pixelSize: Theme.fontBody
                                wrapMode: Text.Wrap; Layout.fillWidth: true
                            }
                        }
                    }
                }
            }
        }
    }
}
