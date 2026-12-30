import QtQuick
import VaultUI
Text {
    property string name: ""
    property int size: Math.round(24 * Theme.scale)
    readonly property var codes: ({ chat: "\ue0c9", shield: "\ue9e0", security: "\ue9e0", science: "\uea4b", attacklab: "\uea4b", history: "\ue8b3", activity: "\ue8b3",
        monitoring: "\uf190", monitor: "\uf190", settings: "\ue8b8", terminal: "\ueb8e", console: "\ueb8e", lock: "\ue899", restart: "\uf053", power: "\uf8c7",
        close: "\ue5cd", minimize: "\ue931", maximize: "\ue3c6", memory: "\ue322", ok: "\uf0be", warning: "\uf083", error: "\uf8b6", menu: "\ue5d2",
        logout: "\ue9ba", person: "\uf0d3", key: "\ue73c", healing: "\ue3f3", wiped: "\ue92b", apps: "\ue5c3" })
    text: codes[name] || codes.apps
    textFormat: Text.PlainText
    font.family: "Material Symbols Rounded"
    font.pixelSize: size
    color: Theme.text
}
