import QtQuick
import QtQuick.Layouts
import VaultUI
Panel {
    id: l
    property string lockedUser: ""     // set when the desktop was locked, not logged out
    property bool busy: false
    property string message: ""
    title: lockedUser ? "Locked" : "Log in"
    text: lockedUser ? "Enter the password of " + lockedUser + " to continue." : ""
    signal unlocked
    function go() {
        if (busy) return
        var u = lockedUser || user.text, p = pw.text
        if (!u || !p) return
        busy = true; message = ""
        pw.clear()
        System.login(u, p, function (r) {
            l.busy = false
            if (r.error) { l.message = r.error.charAt(0).toUpperCase() + r.error.slice(1) + "."; pw.forceActiveFocus(); return }
            user.clear()
            l.unlocked()
        })
    }
    function take() { if (visible) (lockedUser || user.text ? pw : user).forceActiveFocus() }
    onVisibleChanged: { message = ""; Qt.callLater(take) }
    onEnabledChanged: Qt.callLater(take)
    VTextField { id: user; visible: !l.lockedUser; enabled: !l.busy; focus: true; placeholderText: "User name"; maximumLength: 32; Layout.fillWidth: true; onAccepted: pw.forceActiveFocus(); KeyNavigation.tab: pw }
    Secret { id: pw; enabled: !l.busy; placeholderText: "Password"; Layout.fillWidth: true; onAccepted: l.go() }
    VButton { primary: true; enabled: !l.busy; text: l.busy ? "Checking" : l.lockedUser ? "Unlock" : "Log in"; Layout.fillWidth: true; onClicked: l.go() }
    PlainText { visible: text !== ""; text: l.message; color: Theme.bad; wrapMode: Text.Wrap; horizontalAlignment: Text.AlignHCenter; Layout.fillWidth: true }
    VButton { visible: l.lockedUser !== ""; enabled: !l.busy; text: "Log out and close all apps"; Layout.alignment: Qt.AlignHCenter; onClicked: System.logout() }
}
