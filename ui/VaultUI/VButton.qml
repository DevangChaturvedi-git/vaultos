import QtQuick
import QtQuick.Controls.Basic
Button {
    id: b
    property bool primary: false
    property bool danger: false
    implicitHeight: Theme.target
    leftPadding: Math.round(14 * Theme.scale); rightPadding: leftPadding
    font.pixelSize: Theme.fontSmall
    font.weight: primary ? Font.DemiBold : Font.Medium
    contentItem: Text {
        text: b.text
        textFormat: Text.PlainText
        font: b.font
        color: !b.enabled ? Theme.muted : b.primary ? Theme.onAccent : b.danger ? Theme.bad : Theme.text
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
    background: Rectangle {
        radius: 8
        color: b.primary && b.enabled ? (b.down ? Qt.darker(Theme.accent, 1.15) : Theme.accent)
                                      : b.down || b.hovered ? Theme.line : Theme.surface
        border.width: b.visualFocus ? 2 : b.primary && b.enabled ? 0 : 1
        border.color: b.visualFocus ? (b.primary ? Theme.text : Theme.accent) : Theme.line
    }
}
