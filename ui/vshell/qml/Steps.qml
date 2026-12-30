import QtQuick
import VaultUI
// Start-up steps exactly as PID 1 recorded them. A step appears when it happens, never before.
Column {
    id: s
    property bool detailed: false
    spacing: 10 * Theme.scale
    Repeater {
        model: System.steps
        delegate: Column {
            required property var modelData
            width: s.width
            Row {
                width: parent.width
                spacing: 10
                Icon {
                    name: modelData.state === "ok" ? "ok" : modelData.state === "bad" ? "error" : "history"
                    color: modelData.state === "ok" ? Theme.ok : modelData.state === "bad" ? Theme.bad : Theme.muted
                    size: 20 * Theme.scale
                }
                PlainText { text: modelData.name; width: parent.width - 180 * Theme.scale }
                PlainText {
                    text: (modelData.state === "ok" ? "Done" : modelData.state === "bad" ? "Failed" : "Working") + "  " + Number(modelData.at).toFixed(1) + " s"
                    color: modelData.state === "bad" ? Theme.bad : Theme.muted
                    font.pixelSize: Theme.fontSmall
                    width: 140 * Theme.scale; horizontalAlignment: Text.AlignRight
                }
            }
            PlainText { visible: s.detailed && text !== ""; text: modelData.detail; color: Theme.muted; font.pixelSize: Theme.fontSmall; font.family: Theme.mono; wrapMode: Text.WrapAnywhere; width: parent.width; leftPadding: 30 * Theme.scale }
        }
    }
}
