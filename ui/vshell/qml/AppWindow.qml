import QtQuick
import QtWayland.Compositor
import QtWayland.Compositor.XdgShell
import VaultUI
// One app window. The title and icon come from our own list, chosen by the client's user id:
// what the app says about itself is never shown.
Item {
    id: w
    required property var app
    required property var toplevel
    required property var xdg
    property bool maximized: false
    property bool minimized: false
    property bool active: false
    property rect normal
    readonly property int bar: Math.round(38 * Theme.scale)
    readonly property int edge: 6
    signal activated
    visible: !minimized
    width: app.width + 2; height: app.height + bar + 1

    function sendSize() { toplevel.sendConfigure(Qt.size(Math.max(1, width - 2), Math.max(1, height - bar - 1)), active ? [XdgToplevel.ActivatedState] : []) }
    function toggleMax() {
        if (maximized) { x = normal.x; y = normal.y; width = normal.width; height = normal.height }
        else { normal = Qt.rect(x, y, width, height); x = 0; y = 0; width = parent.width; height = parent.height }
        maximized = !maximized
        sendSize()
    }
    function close() { toplevel.sendClose() }
    onActiveChanged: { sendSize(); if (active) surface.takeFocus() }
    Component.onCompleted: sendSize()

    Rectangle { anchors.fill: parent; color: Theme.surface; border.width: 1; border.color: w.active ? Theme.accent : Theme.line; radius: w.maximized ? 0 : 8 }

    Item {
        id: title
        anchors { left: parent.left; right: parent.right; top: parent.top }
        height: w.bar
        MouseArea {
            anchors.fill: parent
            property point from
            onPressed: function (m) { w.activated(); from = Qt.point(m.x, m.y) }
            onPositionChanged: function (m) {
                if (w.maximized) return
                w.x = Math.max(80 - w.width, Math.min(w.parent.width - 80, w.x + m.x - from.x))
                w.y = Math.max(0, Math.min(w.parent.height - w.bar, w.y + m.y - from.y))
            }
            onDoubleClicked: w.toggleMax()
        }
        Row {
            anchors { left: parent.left; leftMargin: 12; verticalCenter: parent.verticalCenter }
            spacing: 8
            Icon { name: w.app.id; size: 18 * Theme.scale; color: w.active ? Theme.accent : Theme.muted }
            PlainText { text: w.app.name; color: w.active ? Theme.text : Theme.muted; font.pixelSize: Theme.fontSmall; font.weight: Font.DemiBold }
        }
        Row {
            anchors { right: parent.right; rightMargin: 6; verticalCenter: parent.verticalCenter }
            Repeater {
                model: [["minimize", "Minimise"], ["maximize", "Maximise"], ["close", "Close"]]
                delegate: Rectangle {
                    required property var modelData
                    width: 34 * Theme.scale; height: 28 * Theme.scale; radius: 6
                    color: area.containsMouse ? Theme.line : "transparent"
                    Accessible.role: Accessible.Button
                    Accessible.name: modelData[1] + " " + w.app.name
                    Icon { anchors.centerIn: parent; name: modelData[0]; size: 17 * Theme.scale }
                    MouseArea {
                        id: area
                        anchors.fill: parent
                        hoverEnabled: true
                        onClicked: modelData[0] === "close" ? w.close() : modelData[0] === "maximize" ? w.toggleMax() : (w.minimized = true)
                    }
                }
            }
        }
    }

    ShellSurfaceItem {
        id: surface
        anchors { fill: parent; topMargin: w.bar; leftMargin: 1; rightMargin: 1; bottomMargin: 1 }
        shellSurface: w.xdg
        moveItem: w
        autoCreatePopupItems: true
        inputEventsEnabled: w.visible
        onSurfaceDestroyed: w.destroy()
    }
    // A press anywhere in the window brings it forward and still reaches the app.
    MouseArea { anchors.fill: surface; propagateComposedEvents: true; enabled: !w.active; onPressed: function (m) { w.activated(); m.accepted = false } }

    Repeater {   // resize from the right edge, the bottom edge and the corner
        model: w.maximized ? [] : [[1, 0], [0, 1], [1, 1]]
        delegate: MouseArea {
            required property var modelData
            property point from
            x: modelData[0] ? w.width - w.edge : 0
            y: modelData[1] ? w.height - w.edge : w.bar
            width: modelData[0] ? w.edge + 2 : w.width - w.edge
            height: modelData[1] ? w.edge + 2 : w.height - w.edge - w.bar
            hoverEnabled: true
            cursorShape: modelData[0] && modelData[1] ? Qt.SizeFDiagCursor : modelData[0] ? Qt.SizeHorCursor : Qt.SizeVerCursor
            onPressed: function (m) { w.activated(); from = mapToItem(w.parent, m.x, m.y); w.normal = Qt.rect(w.x, w.y, w.width, w.height) }
            onPositionChanged: function (m) {
                if (!pressed) return
                var p = mapToItem(w.parent, m.x, m.y)
                if (modelData[0]) w.width = Math.max(w.app.minWidth + 2, Math.min(w.parent.width, w.normal.width + p.x - from.x))
                if (modelData[1]) w.height = Math.max(w.app.minHeight + w.bar, Math.min(w.parent.height, w.normal.height + p.y - from.y))
                w.sendSize()
            }
        }
    }
}
