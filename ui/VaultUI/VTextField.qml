import QtQuick
import QtQuick.Controls.Basic
TextField {
    id: f
    implicitHeight: Math.round(40 * Theme.scale)
    leftPadding: 12; rightPadding: 12
    color: Theme.text
    placeholderTextColor: Theme.muted
    selectionColor: Theme.accent
    selectedTextColor: Theme.onAccent
    font.pixelSize: Theme.fontBody
    background: Rectangle {
        radius: 8
        color: Theme.surface
        border.width: f.activeFocus ? 2 : 1
        border.color: f.activeFocus ? Theme.accent : Theme.muted
    }
}
