import QtQuick
import QtQuick.Layouts
import VaultUI
// The frame shared by every trusted screen: logo, title, text, then the screen's own controls.
Item {
    id: p
    property string title: ""
    property string text: ""
    property color tone: Theme.text
    default property alias content: col.data
    ColumnLayout {
        id: col
        anchors.centerIn: parent
        width: Math.min(parent.width - 80, 460 * Theme.scale)
        spacing: 16 * Theme.scale
        Logo { Layout.alignment: Qt.AlignHCenter; Layout.bottomMargin: 18 * Theme.scale }
        PlainText { visible: p.title !== ""; text: p.title; color: p.tone; font.pixelSize: Theme.fontTitle; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.Wrap; Layout.fillWidth: true }
        PlainText { visible: p.text !== ""; text: p.text; color: Theme.muted; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.Wrap; Layout.fillWidth: true }
    }
}
