import QtQuick
// State shown as sign + word + colour, never by colour alone. Anything unexpected is "Could not confirm".
Text {
    property string status: "unknown"
    readonly property var look: ({ ok: ["✓ OK", Theme.ok], warn: ["! Warning", Theme.warn], bad: ["✕ Failed", Theme.bad] })[status]
                                || ["? Could not confirm", Theme.unknown]
    text: look[0]
    color: look[1]
    textFormat: Text.PlainText
    font.pixelSize: Theme.fontSmall
    font.weight: Font.DemiBold
}
