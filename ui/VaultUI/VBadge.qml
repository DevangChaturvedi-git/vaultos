import QtQuick
Rectangle {
    property alias text: t.text
    property color tone: Theme.muted
    implicitWidth: t.implicitWidth + 16; implicitHeight: t.implicitHeight + 6
    radius: height / 2; color: "transparent"; border.width: 1; border.color: tone
    PlainText { id: t; anchors.centerIn: parent; color: parent.tone; font.pixelSize: Theme.fontSmall }
}
