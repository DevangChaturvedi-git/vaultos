import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI

Item {
    id: root
    property var backend: Backend
    // Not a shell: only these words are ever sent, and the gateway checks them again.
    readonly property var commands: ["status", "state", "health", "audit-tail", "tls-fingerprint", "sandbox-test", "app-test", "gateway-test", "version"]   // no tpm-test: it needs the PIN
    property bool busy: false
    property int maxLines: 2000

    ListModel { id: lines }
    Component.onCompleted: { print_("Type a command, or 'help'."); input.forceActiveFocus() }

    function print_(text) {
        String(text).split("\n").forEach(function (l) { lines.append({ line: l }) })
        if (lines.count > maxLines) lines.remove(0, lines.count - maxLines)
        out.positionViewAtEnd()
    }
    // The system answers some commands with JSON. Shows it as "name: value" lines; other text stays as it is.
    function readable(output) {
        var data
        try { data = JSON.parse(output) } catch (e) { return output }
        return data !== null && typeof data === "object" ? block(data, "").join("\n") : output
    }
    function block(data, indent) {
        var out = []
        for (var key in data) {
            var v = data[key], name = indent + (Array.isArray(data) ? "-" : key + ":")
            if (v !== null && typeof v === "object") out = out.concat([name], block(v, indent + "  "))
            else if (String(v).trim().indexOf("\n") >= 0) out = out.concat([name], String(v).trim().split("\n").map(function (l) { return indent + "  " + l.trim() }))
            else out.push(name + " " + (v === "" || v === null ? "none" : v))
        }
        return out
    }
    function run() {
        var cmd = input.text.trim()
        if (!cmd || busy) return
        input.clear()
        print_("vaultos> " + cmd)
        if (cmd === "help") return print_("Commands: " + commands.join(", ") + ", clear")
        if (cmd === "clear") return lines.clear()
        if (commands.indexOf(cmd) < 0) return print_("Unknown command. VaultOS has no shell. Type 'help'.")
        busy = true
        backend.post("/api/admin/console", { cmd: cmd }, function (status, body) {
            busy = false
            print_(status === 200 && body && body.output !== undefined ? readable(body.output)
                   : "error: " + (body && body.error ? body.error : "no answer") + " (" + status + ")")
        })
    }

    Rectangle { anchors.fill: parent; color: Theme.bg }
    ColumnLayout {
        anchors { fill: parent; margins: 16 }
        ListView {
            id: out
            objectName: "out"
            Layout.fillWidth: true; Layout.fillHeight: true
            clip: true
            model: lines
            ScrollBar.vertical: ScrollBar { }
            delegate: PlainText { required property string line; width: ListView.view.width - 12; text: line; color: Theme.text; font.family: "JetBrains Mono"; font.pixelSize: Theme.fontSmall; wrapMode: Text.WrapAnywhere }
        }
        VTextField {
            id: input
            objectName: "input"
            Layout.fillWidth: true
            maximumLength: 64
            font.family: "JetBrains Mono"
            placeholderText: root.busy ? "Running" : "Command"
            Accessible.name: "Command"
            onAccepted: root.run()
        }
    }
}
