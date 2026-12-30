.pragma library
var LEVELS = ["Information", "Suspicious", "Serious", "Confirmed tampering"]
// Plain words for the events that the system writes. Unknown events are shown exactly as written.
var EVENTS = {
    "login": "Logged in", "login failed": "Login failed", "account locked": "Account locked after wrong passwords",
    "chat": "Asked the LLM a question", "quota": "Reached a usage limit", "possible model extraction": "Possible attempt to copy the model by questions",
    "admin access denied": "Tried an admin action without permission", "user created": "Created an account",
    "wrong PIN": "Wrong PIN entered", "TPM lockout": "The TPM stopped accepting PINs for a while", "unlocked": "VaultOS was unlocked",
    "provisioned": "VaultOS was set up", "model loaded": "The LLM was decrypted and loaded", "model not loaded": "The LLM could not be loaded",
    "llm started": "The LLM started", "llm exited, restarting": "The LLM stopped and was restarted",
    "level 2 lockdown": "VaultOS locked itself down", "lockdown acknowledged": "The owner reviewed the lockdown",
    "level 3 key destruction": "The keys were destroyed", "wipe challenge issued": "A wipe was prepared", "wipe order rejected": "A wipe order was refused",
    "update installed": "An update was installed", "update uploaded": "An update file was received", "update rejected": "An update was refused",
    "update rejected (rollback)": "An older version was refused", "slot confirmed": "The running version was confirmed",
    "system prompt changed": "The LLM's instructions were changed", "PIN changed": "The PIN was changed", "PIN not changed": "The PIN could not be changed", "user deleted": "Deleted an account",
    "password changed": "Changed the password", "limits changed": "Changed the limits", "desktop restarted": "The desktop stopped and was restarted",
    "power button": "The power button was pressed",
    "network API turned on": "The network API was turned on", "network API turned off": "The network API was turned off",
    "remote lock requested": "An admin locked VaultOS"
}
function say(event) { return Object.prototype.hasOwnProperty.call(EVENTS, event) ? EVENTS[event] : event }

// The gateway answers with a string today and an object later (INTERFACES.md). Anything else is not proof.
function chain(c) {
    if (c === "intact" || (c && c.ok === true)) return { status: "ok", text: "No changed or missing entries were found." }
    if (c && c.ok === false && c.broken_at) return { status: "bad", text: "The log was changed at entry " + c.broken_at }
    if (c && c.ok === false) return { status: "unknown", text: "The log could not be checked: " + (c.detail || "no reason given") }
    if (typeof c === "string" && c.indexOf("broken") >= 0) return { status: "bad", text: "The log was changed: " + c }
    return { status: "unknown", text: typeof c === "string" && c ? c : "The log was not checked" }
}

function filter(records, level, text) {
    var q = text.trim().toLowerCase()
    return records.filter(function (r) {
        return r.level >= level && (!q || [r.actor, r.event, say(r.event), r.detail].join(" ").toLowerCase().indexOf(q) >= 0)
    }).reverse()
}
