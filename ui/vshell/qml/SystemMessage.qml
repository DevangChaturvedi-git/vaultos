import QtQuick
import QtQuick.Layouts
import VaultUI
// A message from the system itself, above every app window.
Rectangle {
    id: m
    property string title: ""
    property string text: ""
    property string confirm: "OK"
    property string cancel: ""
    property color tone: Theme.text
    signal confirmed
    signal cancelled
    anchors.fill: parent
    z: 10
    color: Theme.dark ? "#C0000000" : "#80000000"
    MouseArea { anchors.fill: parent; hoverEnabled: true }
    VCard {
        anchors.centerIn: parent
        width: 480 * Theme.scale; height: col.implicitHeight + 48
        ColumnLayout {
            id: col
            anchors { fill: parent; margins: 24 }
            spacing: 14
            PlainText { text: m.title; color: m.tone; font.pixelSize: Theme.fontTitle; wrapMode: Text.Wrap; Layout.fillWidth: true }
            PlainText { text: m.text; color: Theme.muted; wrapMode: Text.Wrap; Layout.fillWidth: true }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                VButton { visible: m.cancel !== ""; text: m.cancel; onClicked: m.cancelled() }
                VButton { text: m.confirm; primary: true; onClicked: m.confirmed() }
            }
        }
    }
}
