import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
Item {
    id: d
    property alias area: area
    property var windows: []
    property var current: null
    property string message: ""
    signal lockRequested

    function open(app) {
        for (var i = 0; i < windows.length; i++)
            if (windows[i].app.id === app.id) { activate(windows[i]); return }
        message = ""
        System.launch(app.id, function (r) {
            if (r.error) d.message = app.name + " did not open: " + r.error
            else waiting.createObject(d, { app: app })
        })
    }
    // An app that ends before it shows a window must not fail silently.
    Component {
        id: waiting
        Timer {
            required property var app
            interval: 10000; running: true
            onTriggered: {
                if (!d.windows.some(function (w) { return w.app.id === app.id }) && !opened) d.message = app.name + " was started but showed no window"
                destroy()
            }
            property bool opened: false
            property Connections seen: Connections { target: d; function onWindowsChanged() { if (d.windows.some(function (w) { return w.app.id === app.id })) opened = true } }
        }
    }
    function add(w) {
        w.x = Math.max(0, (area.width - w.width) / 2 + (windows.length % 5) * 28 - 56)
        w.y = Math.max(0, (area.height - w.height) / 2 + (windows.length % 5) * 28 - 56)
        if (w.width > area.width) w.width = area.width
        if (w.height > area.height) w.height = area.height
        w.activated.connect(function () { d.activate(w) })
        w.Component.destruction.connect(function () { d.remove(w) })
        windows = windows.concat([w])
        activate(w)
    }
    function remove(w) {
        windows = windows.filter(function (x) { return x !== w })
        if (current === w) { current = null; focusTop() }
    }
    function activate(w) {
        w.minimized = false
        var top = 0
        for (var i = 0; i < windows.length; i++) { top = Math.max(top, windows[i].z); if (windows[i] !== w) windows[i].active = false }
        w.z = top + 1
        w.active = true
        current = w
    }
    function focusTop() {
        var best = null
        for (var i = 0; i < windows.length; i++)
            if (!windows[i].minimized && (!best || windows[i].z > best.z)) best = windows[i]
        if (best) activate(best)
    }
    function next() {
        if (windows.length < 1) return
        activate(windows[(windows.indexOf(current) + 1) % windows.length])
    }

    Rectangle {   // wallpaper
        anchors.fill: parent
        gradient: Gradient {
            GradientStop { position: 0; color: Theme.dark ? "#101B2B" : "#DCE8F7" }
            GradientStop { position: 1; color: Theme.dark ? "#0A0D12" : "#F3F5F8" }
        }
        Logo { anchors.centerIn: parent; size: 64; opacity: 0.12 }
    }

    Rectangle {   // top bar
        id: bar
        anchors { left: parent.left; right: parent.right; top: parent.top }
        height: Math.round(36 * Theme.scale)
        color: Theme.surface
        z: 2
        RowLayout {
            anchors { fill: parent; leftMargin: 14; rightMargin: 6 }
            spacing: 18
            Logo { size: 15 * Theme.scale }
            Item { Layout.fillWidth: true }
            PlainText { text: System.llm ? "LLM ready" : "LLM not ready"; color: System.llm ? Theme.ok : Theme.warn; font.pixelSize: Theme.fontSmall }
            PlainText { text: System.memoryTotal ? "Memory " + (System.memoryUsed / 1024).toFixed(1) + " of " + (System.memoryTotal / 1024).toFixed(1) + " GB" : "Memory: could not confirm"; color: Theme.muted; font.pixelSize: Theme.fontSmall }
            PlainText { text: "Unlocked"; color: Theme.muted; font.pixelSize: Theme.fontSmall }
            PlainText {
                font.pixelSize: Theme.fontSmall
                Timer { interval: 1000; running: d.visible; repeat: true; triggeredOnStart: true; onTriggered: { var t = new Date().toISOString(); parent.text = t.slice(0, 10) + "  " + t.slice(11, 16) + " UTC" } }
            }
            VButton { text: System.user; onClicked: menu.open(); Accessible.name: "Menu for " + System.user
                Menu {
                    id: menu
                    y: parent.height + 4
                    background: VCard { implicitWidth: 220 * Theme.scale }
                    component Entry: MenuItem {
                        id: e
                        contentItem: PlainText { text: e.text; font.pixelSize: Theme.fontSmall }
                        background: Rectangle { color: e.highlighted ? Theme.line : "transparent"; radius: 6 }
                    }
                    Entry { text: "Lock"; onTriggered: d.lockRequested() }
                    Entry { text: "Log out"; onTriggered: System.logout() }
                    Entry { text: "Restart"; onTriggered: System.reboot() }
                    Entry { text: "Shut down"; onTriggered: System.powerOff() }
                }
            }
        }
    }

    Item { id: area; anchors { left: parent.left; right: parent.right; top: bar.bottom; bottom: dock.top; bottomMargin: 8 } clip: true }

    PlainText { visible: text !== ""; text: d.message; color: Theme.bad; anchors { horizontalCenter: parent.horizontalCenter; bottom: dock.top; bottomMargin: 14 } }

    // Settings can only ask for this. The PIN itself is typed on the start screen, never on the desktop.
    SystemMessage {
        visible: System.ask === "change-pin"
        title: "Change the PIN"
        text: "The key can be sealed with a new PIN only while VaultOS starts. Restart, then choose Change PIN on the PIN screen."
        cancel: "Not now"; confirm: "Restart"
        onCancelled: System.ask = ""
        onConfirmed: System.reboot()
    }
    SystemMessage {
        visible: System.notice !== ""
        title: System.noticeBad ? "Update failed" : "Update finished"
        tone: System.noticeBad ? Theme.bad : Theme.text
        text: System.notice
        confirm: "OK"
        onConfirmed: System.noticeRead()
    }

    Rectangle {
        id: dock
        anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: 10 }
        width: apps.width + 20; height: apps.height + 14
        radius: 16; color: Theme.surface; border.width: 1; border.color: Theme.line
        Row {
            id: apps
            anchors.centerIn: parent
            spacing: 4
            Repeater {
                model: System.apps.filter(function (a) { return !a.adminOnly || System.role === "admin" })
                delegate: Rectangle {
                    required property var modelData
                    readonly property bool running: d.windows.some(function (w) { return w.app.id === modelData.id })
                    width: 104 * Theme.scale; height: 62 * Theme.scale; radius: 10
                    color: hover.containsMouse || activeFocus ? Theme.line : "transparent"
                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: modelData.name
                    Keys.onReturnPressed: d.open(modelData)
                    Column {
                        anchors.centerIn: parent
                        spacing: 4
                        Icon { name: modelData.id; size: 26 * Theme.scale; color: parent.parent.running ? Theme.accent : Theme.text; anchors.horizontalCenter: parent.horizontalCenter }
                        PlainText { text: modelData.name; font.pixelSize: Math.round(12.5 * Theme.scale); anchors.horizontalCenter: parent.horizontalCenter }
                    }
                    Rectangle { visible: parent.running; width: 18; height: 3; radius: 2; color: Theme.accent; anchors { bottom: parent.bottom; bottomMargin: 2; horizontalCenter: parent.horizontalCenter } }
                    MouseArea { id: hover; anchors.fill: parent; hoverEnabled: true; onClicked: d.open(modelData) }
                }
            }
        }
    }
}
