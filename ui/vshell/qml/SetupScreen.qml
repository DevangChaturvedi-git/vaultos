import QtQuick
import QtQuick.Layouts
import VaultUI
Panel {
    id: s
    property bool wiped: System.state === "wiped"
    property bool begun: false
    property bool busy: false
    property string message: ""
    title: wiped && !begun ? "This device was wiped" : "Set up VaultOS"
    tone: wiped && !begun ? Theme.bad : Theme.text
    text: wiped && !begun ? "The encryption keys were destroyed, so the old data cannot be opened again. " + System.reason
                          : "Choose a PIN for this device and the first admin account."
    function problem() {
        if (pin.text.length < 6) return "The PIN needs at least 6 characters."
        if (pin.text !== pin2.text) return "The two PINs are different."
        if (!/^[a-z0-9_-]{2,32}$/.test(user.text)) return "The user name needs 2 to 32 small letters, digits, - or _."
        if (pw.text.length < 12) return "The password needs at least 12 characters."
        if (pw.text !== pw2.text) return "The two passwords are different."
        return ""
    }
    function go() {
        if (busy) return
        message = problem()
        if (message) return
        busy = true
        System.setup(pin.text, user.text, pw.text, function (r) {
            s.busy = false
            if (r.error) { s.message = r.error; return }
            pin.clear(); pin2.clear(); pw.clear(); pw2.clear()
        })
    }
    function take() { if (visible && pin.visible && !pin2.text) pin.forceActiveFocus() }
    onVisibleChanged: Qt.callLater(take)
    Component.onCompleted: Qt.callLater(take)
    VButton { visible: s.wiped && !s.begun; primary: true; text: "Set up again"; Layout.alignment: Qt.AlignHCenter; onClicked: { s.begun = true; pin.forceActiveFocus() } }
    ColumnLayout {
        visible: !s.wiped || s.begun
        enabled: !s.busy
        spacing: 10 * Theme.scale
        Layout.fillWidth: true
        Secret { id: pin; focus: true; placeholderText: "PIN, 6 characters or more"; Layout.fillWidth: true; KeyNavigation.tab: pin2 }
        Secret { id: pin2; placeholderText: "Repeat the PIN"; Layout.fillWidth: true; KeyNavigation.tab: user }
        VTextField { id: user; placeholderText: "Admin user name"; maximumLength: 32; Layout.fillWidth: true; Layout.topMargin: 10; KeyNavigation.tab: pw }
        Secret { id: pw; placeholderText: "Admin password, 12 characters or more"; Layout.fillWidth: true; KeyNavigation.tab: pw2 }
        Secret { id: pw2; placeholderText: "Repeat the password"; Layout.fillWidth: true; onAccepted: s.go() }
        VButton { primary: true; text: s.busy ? "Setting up" : "Set up"; Layout.fillWidth: true; onClicked: s.go() }
        PlainText { visible: text !== ""; text: s.message; color: Theme.bad; wrapMode: Text.Wrap; Layout.fillWidth: true }
        PlainText { text: "There is no way to recover a forgotten PIN."; color: Theme.muted; font.pixelSize: Theme.fontSmall }
    }
}
