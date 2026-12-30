import QtQuick
import QtQuick.Layouts
import VaultUI
Panel {
    id: u
    property bool lockdown: System.state === "lockdown"
    property bool reviewed: false
    property bool busy: false
    property bool changing: false
    property string message: ""
    title: lockdown && !reviewed ? "Locked down" : "Enter your PIN"
    tone: lockdown && !reviewed ? Theme.bad : Theme.text
    text: lockdown && !reviewed ? "VaultOS stopped itself and removed its keys from memory. Reason: " + (System.reason || "not recorded")
                                : "The PIN releases the encryption key from the TPM."
    function go() {
        if (busy || pin.text.length === 0) return
        if (changing && new1.text.length < 6) { message = "The new PIN needs at least 6 characters."; return }
        if (changing && new1.text !== new2.text) { message = "The two new PINs are different."; return }
        var n = changing ? new1.text : ""
        new1.clear(); new2.clear()
        busy = true; message = ""
        var p = pin.text
        pin.clear()
        System.unlock(p, lockdown, n, function (r) {
            u.busy = false
            if (!r.error) return
            u.message = r.error === "wrong PIN" ? "Wrong PIN. " + (r.tries_left > 0 ? r.tries_left + (r.tries_left === 1 ? " try" : " tries") + " left before VaultOS locks down." : "VaultOS is locking down.")
                                                : r.error
            pin.forceActiveFocus()
        })
    }
    function take() { if (visible) pin.forceActiveFocus() }
    onVisibleChanged: Qt.callLater(take)
    Component.onCompleted: Qt.callLater(take)
    VButton { visible: u.lockdown && !u.reviewed; primary: true; text: "I have read the reason"; Layout.alignment: Qt.AlignHCenter; onClicked: { u.reviewed = true; pin.forceActiveFocus() } }
    Secret { id: pin; visible: !u.lockdown || u.reviewed; enabled: !u.busy; placeholderText: "PIN"; horizontalAlignment: TextInput.AlignHCenter; Layout.fillWidth: true; focus: true; onAccepted: u.changing ? new1.forceActiveFocus() : u.go() }
    Secret { id: new1; visible: pin.visible && u.changing; enabled: !u.busy; placeholderText: "New PIN, 6 characters or more"; horizontalAlignment: TextInput.AlignHCenter; Layout.fillWidth: true; onAccepted: new2.forceActiveFocus() }
    Secret { id: new2; visible: new1.visible; enabled: !u.busy; placeholderText: "Repeat the new PIN"; horizontalAlignment: TextInput.AlignHCenter; Layout.fillWidth: true; onAccepted: u.go() }
    VButton { visible: pin.visible; primary: true; enabled: !u.busy && pin.text !== ""; text: u.busy ? "Checking" : u.changing ? "Unlock and change PIN" : "Unlock"; Layout.fillWidth: true; onClicked: u.go() }
    VButton { visible: pin.visible && !u.busy; text: u.changing ? "Keep my PIN" : "Change PIN"; Layout.alignment: Qt.AlignHCenter; onClicked: { u.changing = !u.changing; u.message = ""; pin.forceActiveFocus() } }
    PlainText { visible: text !== ""; text: u.message; color: Theme.bad; wrapMode: Text.Wrap; horizontalAlignment: Text.AlignHCenter; Layout.fillWidth: true }
    Steps { visible: u.busy; Layout.fillWidth: true }
}
