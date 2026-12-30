import QtQuick
import VaultUI
Row {
    id: logo
    property int size: 34
    spacing: size * 0.36
    Rectangle {
        width: logo.size * 1.12; height: width; radius: width * 0.24
        color: Theme.accent
        anchors.verticalCenter: parent.verticalCenter
        Rectangle {   // a keyhole
            width: parent.width * 0.3; height: width; radius: width / 2; color: Theme.onAccent
            anchors { horizontalCenter: parent.horizontalCenter; top: parent.top; topMargin: parent.height * 0.24 }
        }
        Rectangle {
            width: parent.width * 0.14; height: parent.height * 0.34; radius: width / 3; color: Theme.onAccent
            anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: parent.height * 0.2 }
        }
    }
    PlainText { text: "VaultOS"; font.pixelSize: logo.size; font.weight: Font.DemiBold; anchors.verticalCenter: parent.verticalCenter }
}
