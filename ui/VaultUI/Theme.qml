pragma Singleton
import QtQuick

// Shared look. `Prefs` is set by vapp and vshell from the user's saved settings.
QtObject {
    readonly property bool dark: Prefs.dark
    readonly property real scale: Prefs.scale

    readonly property color bg: dark ? "#0E1116" : "#F6F7F9"
    readonly property color surface: dark ? "#171B22" : "#FFFFFF"
    readonly property color line: dark ? "#2B313B" : "#D5DAE1"
    readonly property color text: dark ? "#E8EAED" : "#14171C"
    readonly property color muted: dark ? "#9AA3AE" : "#5B6470"
    readonly property color accent: dark ? "#5AA9FF" : "#1F6FEB"
    readonly property color onAccent: dark ? "#0B1420" : "#FFFFFF"
    readonly property color ok: dark ? "#3FB950" : "#1A7F37"
    readonly property color warn: dark ? "#D29922" : "#9A6700"
    readonly property color bad: dark ? "#F85149" : "#CF222E"
    readonly property color unknown: dark ? "#8B949E" : "#6E7781"

    readonly property int fontBody: Math.round(17 * scale)
    readonly property int fontTitle: Math.round(28 * scale)
    readonly property int fontSmall: Math.round(14 * scale)
    readonly property int target: Math.round(36 * scale)
    readonly property string mono: "JetBrains Mono"
}
