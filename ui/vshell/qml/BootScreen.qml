import QtQuick
import QtQuick.Layouts
import VaultUI
Panel {
    id: b
    property bool detailed: false
    readonly property bool fault: System.state === "fault"
    title: fault ? "VaultOS cannot start safely" : ""
    tone: Theme.bad
    text: fault ? System.reason : System.answering ? "" : "Waiting for the system"
    Steps { detailed: b.detailed; Layout.fillWidth: true }
    PlainText { text: b.detailed ? "Press D to hide the details" : "Press D for details"; color: Theme.muted; font.pixelSize: Theme.fontSmall; Layout.alignment: Qt.AlignHCenter }
}
