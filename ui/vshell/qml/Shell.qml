import QtQuick
import QtQuick.Window
import QtWayland.Compositor
import QtWayland.Compositor.XdgShell
import VaultUI

WaylandCompositor {
    id: comp
    socketName: WaylandSocket
    // The desktop exists on screen only when the system runs, somebody is logged in and it is not locked.
    property bool locked: false
    property string lockedUser: ""
    readonly property bool running: System.state === "running"
    readonly property bool open: running && System.loggedIn && !locked
    onOpenChanged: if (!open) defaultSeat.keyboardFocus = null; else if (win.desk.current) win.desk.activate(win.desk.current)

    function lock() { if (open) { lockedUser = System.user; locked = true } }
    property Connections sessions: Connections {
        target: System
        function onIdle() { comp.lock() }
        function onSessionChanged() { if (!System.loggedIn) { comp.locked = false; comp.lockedUser = "" } }
    }

    WaylandOutput {
        sizeFollowsWindow: true
        window: Window {
            id: win
            property alias desk: desktop
            width: 1920; height: 1080
            visible: true
            title: "VaultOS"
            color: Theme.bg

            Desktop { id: desktop; anchors.fill: parent; visible: comp.open; enabled: visible; onLockRequested: comp.lock() }

            Item {
                id: trusted
                anchors.fill: parent
                visible: !comp.open
                enabled: visible
                focus: visible
                readonly property string screen: !System.answering || System.state === "fault" || System.state === "" ? "boot"
                    : System.state === "setup" || System.state === "wiped" ? "setup"
                    : System.state === "locked" || System.state === "lockdown" ? "unlock" : "login"
                Rectangle { anchors.fill: parent; color: Theme.bg }
                BootScreen { id: boot; anchors.fill: parent; visible: trusted.screen === "boot"; focus: visible; Keys.onPressed: function (e) { if (e.key === Qt.Key_D) detailed = !detailed } }
                SetupScreen { anchors.fill: parent; visible: trusted.screen === "setup" }
                UnlockScreen { anchors.fill: parent; visible: trusted.screen === "unlock" }
                LoginScreen { anchors.fill: parent; visible: trusted.screen === "login"; lockedUser: comp.lockedUser; onUnlocked: { comp.locked = false; comp.lockedUser = "" } }
                PlainText { anchors { left: parent.left; bottom: parent.bottom; margins: 18 } text: "VaultOS " + System.version; color: Theme.muted; font.pixelSize: Theme.fontSmall }
                Row {
                    anchors { right: parent.right; bottom: parent.bottom; margins: 14 }
                    spacing: 8
                    VButton { text: "Restart"; onClicked: System.reboot() }
                    VButton { text: "Shut down"; onClicked: System.powerOff() }
                }
            }

            Shortcut { sequences: ["Meta+L", "Ctrl+Alt+L"]; onActivated: comp.lock() }
            Shortcut { sequences: ["Meta+Tab", "Ctrl+Tab"]; enabled: comp.open; onActivated: desktop.next() }
            Shortcut { sequences: ["Meta+Q", "Ctrl+Q"]; enabled: comp.open && desktop.current; onActivated: desktop.current.close() }
            Shortcut { sequences: ["Meta+M", "Ctrl+M"]; enabled: comp.open && desktop.current; onActivated: { desktop.current.minimized = true; desktop.focusTop() } }
        }
    }

    XdgShell {
        onToplevelCreated: function (toplevel, xdgSurface) {
            var id = System.appForUser(xdgSurface.surface.client.userId)
            if (id) comp.addWindow(id, toplevel, xdgSurface)
            else if (typeof DevApps !== "undefined")   // test build: all apps run as one user, so use the name they give
                toplevel.appIdChanged.connect(function () { comp.addWindow(toplevel.appId.replace("vaultos.", ""), toplevel, xdgSurface) })
            else comp.refuse(xdgSurface.surface.client)
        }
    }
    // Never close a client while its request is being handled: that would crash the shell.
    function refuse(client) { Qt.callLater(function () { if (client) client.close() }) }
    function addWindow(id, toplevel, xdgSurface) {
        var app = System.apps.find(function (a) { return a.id === id })
        if (!app || desktop.windows.some(function (w) { return w.app.id === id })) { refuse(xdgSurface.surface.client); return }
        desktop.add(windowComponent.createObject(desktop.area, { app: app, toplevel: toplevel, xdg: xdgSurface }))
    }
    XdgDecorationManagerV1 { preferredMode: XdgToplevel.ServerSideDecoration }

    property Component windowComponent: Component { AppWindow { } }
}
