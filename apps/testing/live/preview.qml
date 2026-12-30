import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
import "../../chat" as Chat
import "../../security" as Security
import "../../attacklab" as Lab
import "../../activity" as Activity
import "../../monitor" as Monitor
import "../../settings" as Settings
import "../../console" as Con

// The real app screens on a Mac, for looking at them before the VaultOS image exists.
ApplicationWindow {
    id: win
    width: 1200; height: 820; visible: true
    title: "VaultOS apps, preview on macOS (this is not the OS)"
    color: Theme.bg
    property int page: 0
    LiveBackend { id: asAdmin; who: "ana" }
    Component { id: chat; Chat.Main { backend: asAdmin } }
    Component { id: security; Security.Main { backend: asAdmin } }
    Component { id: lab; Lab.Main { backend: asAdmin; role: "admin" } }
    Component { id: activity; Activity.Main { backend: asAdmin } }
    Component { id: monitor; Monitor.Main { backend: asAdmin } }
    Component { id: settings; Settings.Main { backend: asAdmin; user: "ana"; role: "admin" } }
    Component { id: con; Con.Main { backend: asAdmin } }
    readonly property var pages: [["Chat", chat], ["Security Centre", security], ["Attack Lab", lab], ["Activity", activity],
                                  ["System monitor", monitor], ["Settings", settings], ["Console", con]]
    ColumnLayout {
        anchors.fill: parent
        spacing: 0
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: note.implicitHeight + 16
            color: Theme.warn
            PlainText { id: note; anchors { fill: parent; margins: 8 } wrapMode: Text.Wrap; color: "#000000"; font.pixelSize: 14
                text: "PREVIEW ON macOS, NOT VaultOS. Real: these app screens and the gateway code. Stand-ins: the LLM's answers and the login. No TPM or encrypted disk here, so security checks fail or cannot be confirmed." }
        }
        RowLayout {
            Layout.margins: 10
            Repeater {
                model: win.pages
                VButton { required property var modelData; required property int index
                    text: (win.page === index ? "✓ " : "") + modelData[0]; onClicked: win.page = index }
            }
        }
        Loader { Layout.fillWidth: true; Layout.fillHeight: true; sourceComponent: win.pages[win.page][1] }
    }
}
