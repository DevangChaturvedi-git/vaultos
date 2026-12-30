import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI

Item {
    id: root
    property var backend: Backend
    property string role: Session.role
    property string user: Session.user
    property var prefs: null          // null: not known, so nothing is shown as selected
    property var users: []
    property var limits: null
    property var update: null         // null: not known; {available: null} or {available: {version, newer}}
    property var network: null        // true, false or null (not known)
    property string release: "Could not confirm"
    property string message: ""
    property bool failed: false
    property string confirming: ""    // name of the account that waits for "Yes, delete"
    property string updateError: ""
    property bool installing: false
    readonly property bool admin: role === "admin"   // only hides controls; the gateway decides

    Component.onCompleted: {
        backend.get("/api/me/prefs", function (s, b) { if (s === 200 && b) prefs = b })
        if (admin) { loadUsers(); loadLimits(); loadNetwork(); loadUpdate()
            backend.get("/api/admin/status", function (s, b) { if (s === 200 && b && b.version) release = String(b.version) }) }
    }

    // Shows the real outcome of a change. Returns true only for a 200.
    function report(status, body, done) {
        failed = status !== 200
        message = failed ? (body && body.error ? body.error : "Not changed") + " (" + status + ")" : done
        return !failed
    }
    function loadUsers() { backend.get("/api/admin/users", function (s, b) { users = s === 200 && Array.isArray(b) ? b : []; if (s !== 200) report(s, b, "") }) }
    function loadLimits() { backend.get("/api/admin/limits", function (s, b) { limits = s === 200 && b ? b : null }) }
    function loadNetwork() { backend.get("/api/admin/network-api", function (s, b) { network = s === 200 && b && typeof b.enabled === "boolean" ? b.enabled : null }) }

    function setPrefs(change) {
        if (!prefs) return
        var next = Object.assign({}, prefs, change)
        backend.put("/api/me/prefs", next, function (s, b) { if (report(s, b, "Saved")) prefs = next })
    }
    function changePassword() {
        if (newPassword.text !== repeatPassword.text) { failed = true; message = "The new passwords are different"; return }
        backend.post("/api/me/password", { old: oldPassword.text, "new": newPassword.text }, function (s, b) { report(s, b, "Password changed") })
        oldPassword.clear(); newPassword.clear(); repeatPassword.clear()
    }
    function addUser() {
        backend.post("/api/admin/users", { name: userName.text, password: userPassword.text, role: userAdmin.checked ? "admin" : "user" }, function (s, b) {
            if (report(s, b, "Account created")) { userName.clear(); userAdmin.checked = false; loadUsers() }
        })
        userPassword.clear()
    }
    function userAction(name, action) {
        backend.post("/api/admin/users/" + encodeURIComponent(name) + "/" + action, {}, function (s, b) { report(s, b, "Account updated"); loadUsers() })
    }
    function deleteUser(name) {
        confirming = ""
        backend.del("/api/admin/users/" + encodeURIComponent(name), function (s, b) { report(s, b, "Account deleted"); loadUsers() })
    }
    function saveLimits() {
        var next = Object.assign({}, limits, { req_per_minute: Number(perMinute.text), daily_tokens: Number(perDay.text) })
        backend.put("/api/admin/limits", next, function (s, b) { report(s, b, "Limits saved"); loadLimits() })
    }
    function loadUpdate() {
        backend.get("/api/admin/update", function (s, b) { update = s === 200 && b && b.available !== undefined ? b : null; updateError = s !== 200 && b && b.error ? b.error : "" })
    }
    function installUpdate() {
        installing = true
        backend.post("/api/admin/update/install", {}, function (s, b) { installing = false; report(s, b, "Update installed. VaultOS restarts now."); loadUpdate() })
    }
    function setNetwork(on) {
        backend.put("/api/admin/network-api", { enabled: on }, function (s, b) { report(s, b, on ? "Network API is on" : "Network API is off"); loadNetwork() })
    }

    component Heading: PlainText { color: Theme.text; font.pixelSize: Theme.fontTitle; Layout.topMargin: 18; Layout.fillWidth: true }
    component Info: PlainText { color: Theme.muted; font.pixelSize: Theme.fontSmall; wrapMode: Text.Wrap; Layout.fillWidth: true }
    component Secret: VTextField { echoMode: TextInput.Password; inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText; Accessible.name: placeholderText; Layout.fillWidth: true }

    Rectangle { anchors.fill: parent; color: Theme.bg }

    ColumnLayout {
        anchors { fill: parent; margins: 20 }
        PlainText {
            objectName: "message"
            text: root.message; visible: text !== ""
            color: root.failed ? Theme.bad : Theme.ok
            font.pixelSize: Theme.fontBody; wrapMode: Text.Wrap; Layout.fillWidth: true
        }
        ScrollView {
            id: scroll
            Layout.fillWidth: true; Layout.fillHeight: true
            contentWidth: availableWidth
            ColumnLayout {
                width: Math.min(scroll.availableWidth - 16, 640 * Theme.scale)
                spacing: 8

                Heading { text: "Display"; Layout.topMargin: 0 }
                Info { visible: !root.prefs; text: "Display settings could not be loaded." }
                RowLayout {
                    visible: root.prefs !== null
                    Repeater {
                        model: [["Dark", { dark: true }], ["Light", { dark: false }], ["100%", { scale: 1 }], ["125%", { scale: 1.25 }], ["150%", { scale: 1.5 }]]
                        VButton {
                            required property var modelData
                            readonly property string key: Object.keys(modelData[1])[0]
                            objectName: "pref-" + modelData[0]
                            text: (root.prefs && root.prefs[key] === modelData[1][key] ? "✓ " : "") + modelData[0]
                            onClicked: root.setPrefs(modelData[1])
                        }
                    }
                }

                Heading { text: "Your account" }
                Info { text: "Logged in as " + root.user + (root.admin ? ", admin" : "") }
                Secret { id: oldPassword; objectName: "old"; placeholderText: "Current password" }
                Secret { id: newPassword; objectName: "new"; placeholderText: "New password, at least 12 characters" }
                Secret { id: repeatPassword; objectName: "repeat"; placeholderText: "Repeat the new password" }
                VButton { objectName: "changePassword"; text: "Change password"; enabled: oldPassword.text !== "" && newPassword.text.length >= 12 && repeatPassword.text !== ""; onClicked: root.changePassword() }
                VButton {
                    objectName: "changePin"; text: "Change PIN"; visible: root.admin
                    onClicked: root.backend.post("/api/shell/change-pin", {}, function (s, b) { root.report(s, b, "Follow the message on the desktop") })
                }

                ColumnLayout {
                    objectName: "adminPart"
                    visible: root.admin
                    Layout.fillWidth: true
                    spacing: 8

                    Heading { text: "Accounts" }
                    Repeater {
                        model: root.users
                        RowLayout {
                            id: u
                            required property var modelData
                            readonly property bool locked: new Date(modelData.locked_until).getTime() > Date.now()
                            Layout.fillWidth: true
                            PlainText {
                                Layout.fillWidth: true; elide: Text.ElideRight; color: Theme.text; font.pixelSize: Theme.fontBody
                                text: u.modelData.name + ", " + u.modelData.role + (u.modelData.disabled ? ", disabled" : "") + (u.locked ? ", locked" : "")
                            }
                            VButton { visible: u.locked; text: "Unlock"; onClicked: root.userAction(u.modelData.name, "unlock") }
                            VButton { visible: u.modelData.name !== root.user; text: u.modelData.disabled ? "Enable" : "Disable"
                                onClicked: root.userAction(u.modelData.name, u.modelData.disabled ? "enable" : "disable") }
                            VButton { visible: u.modelData.name !== root.user; objectName: "delete-" + u.modelData.name
                                text: root.confirming === u.modelData.name ? "Yes, delete" : "Delete"
                                onClicked: root.confirming === u.modelData.name ? root.deleteUser(u.modelData.name) : root.confirming = u.modelData.name }
                            VButton { visible: root.confirming === u.modelData.name; text: "Keep"; onClicked: root.confirming = "" }
                        }
                    }
                    RowLayout {
                        VTextField { id: userName; objectName: "userName"; placeholderText: "New user name"; maximumLength: 32; Accessible.name: placeholderText; Layout.fillWidth: true }
                        Secret { id: userPassword; objectName: "userPassword"; placeholderText: "Password" }
                    }
                    RowLayout {
                        CheckBox {
                            id: userAdmin
                            objectName: "userAdmin"; text: "Admin"; font.pixelSize: Theme.fontSmall
                            indicator: Rectangle {
                                x: userAdmin.leftPadding; anchors.verticalCenter: parent.verticalCenter
                                width: 22 * Theme.scale; height: width; radius: 5
                                color: userAdmin.checked ? Theme.accent : Theme.surface
                                border { width: userAdmin.visualFocus ? 2 : 1; color: userAdmin.visualFocus ? Theme.accent : Theme.muted }
                                PlainText { anchors.centerIn: parent; visible: userAdmin.checked; text: "✓"; color: Theme.onAccent; font.pixelSize: Theme.fontSmall }
                            }
                            contentItem: PlainText { leftPadding: userAdmin.indicator.width + 8; text: userAdmin.text; font: userAdmin.font; verticalAlignment: Text.AlignVCenter }
                        }
                        VButton { objectName: "addUser"; text: "Create account"; enabled: userName.text.length >= 2 && userPassword.text.length >= 12; onClicked: root.addUser() }
                    }

                    Heading { text: "Limits for each user" }
                    Info { visible: !root.limits; text: "Limits could not be loaded." }
                    RowLayout {
                        visible: root.limits !== null
                        Info { text: "Questions per minute"; Layout.fillWidth: false }
                        VTextField { id: perMinute; objectName: "perMinute"; Layout.preferredWidth: 90; validator: IntValidator { bottom: 1; top: 120 }
                            text: root.limits ? root.limits.req_per_minute : ""; Accessible.name: "Questions per minute" }
                        Info { text: "Tokens per day"; Layout.fillWidth: false }
                        VTextField { id: perDay; objectName: "perDay"; Layout.preferredWidth: 120; validator: IntValidator { bottom: 100; top: 1000000 }
                            text: root.limits ? root.limits.daily_tokens : ""; Accessible.name: "Tokens per day" }
                        VButton { objectName: "saveLimits"; text: "Save"; enabled: perMinute.acceptableInput && perDay.acceptableInput; onClicked: root.saveLimits() }
                    }

                    Heading { text: "Network API" }
                    Info { objectName: "networkText"; text: root.network === null ? "Could not confirm whether it is on."
                        : root.network ? "On. Other computers that can reach this one can try to log in." : "Off. The LLM can be used only inside VaultOS." }
                    VButton { objectName: "network"; enabled: root.network !== null; text: root.network ? "Turn off" : "Turn on"; onClicked: root.setNetwork(!root.network) }

                    Heading { text: "System" }
                    Info { objectName: "release"; text: "VaultOS release: " + root.release }
                    Info {
                        objectName: "updateText"
                        text: root.updateError ? "The attached update cannot be used: " + root.updateError
                            : root.update === null ? "Could not confirm whether an update disk is attached."
                            : !root.update.available ? "No update disk is attached."
                            : "Update disk: release " + root.update.available.version + (root.update.available.newer ? "" : ", which is not newer than this one")
                    }
                    RowLayout {
                        VButton { objectName: "install"; visible: root.update !== null && root.update.available && root.update.available.newer === true
                            enabled: !root.installing; text: root.installing ? "Installing" : "Install and restart"; onClicked: root.installUpdate() }
                        VButton { text: "Look again"; enabled: !root.installing; onClicked: root.loadUpdate() }
                    }
                }
            }
        }
    }
}
