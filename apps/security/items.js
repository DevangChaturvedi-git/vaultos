.pragma library
// Fixed explanations. States, evidence and times always come from the backend.
var ITEMS = [
    { id: "secure_boot", name: "Secure Boot", about: "The firmware starts only a kernel signed with our own key. This stops an attacker from starting a changed kernel." },
    { id: "integrity", name: "System integrity", about: "Every block of the read-only system is checked against a signed hash when it is read. A changed OS file stops the machine." },
    { id: "disk_encryption", name: "Disk encryption", about: "Accounts, chats and the audit log are on an encrypted disk. A stolen disk shows only unreadable data." },
    { id: "model_encryption", name: "Model encryption", about: "The LLM is stored encrypted. It is readable only in memory while VaultOS runs, so someone who controls the running kernel could still read it." },
    { id: "tpm", name: "TPM", about: "A security chip releases the disk key only for an approved system and the correct PIN. In a VM this chip is software and its state can be copied. Copy protection needs a real chip." },
    { id: "sandbox", name: "LLM sandbox", about: "The LLM runs with no network, no keys and no other files. If it is hacked, it has very little to reach." },
    { id: "firewall", name: "Firewall", about: "Network connections that VaultOS does not expect are dropped." },
    { id: "network_api", name: "Network API", about: "Lets other computers use the LLM. It is safer when switched off." },
    { id: "tamper_level", name: "Tamper level", about: "Level 1 slows an attacker down. Level 2 locks the machine. Level 3 destroys the keys, and needs a signed order or the owner's PIN." }
]
var STATES = ["ok", "warn", "bad", "unknown"]

// One row for each expected item. Anything missing or strange becomes "unknown", never "ok".
function rows(body) {
    var got = {}
    var list = body && Array.isArray(body.items) ? body.items : []
    for (var i = 0; i < list.length; i++) if (list[i] && list[i].id) got[list[i].id] = list[i]
    return ITEMS.map(function (it) {
        var g = got[it.id]
        var ok = g && STATES.indexOf(g.state) >= 0 && g.evidence && (g.checked || body.checked)
        return { itemId: it.id, name: it.name, about: it.about, status: ok ? g.state : "unknown",
                 detail: g && g.detail ? String(g.detail) : "No answer from the system for this check.",
                 evidence: g && g.evidence ? String(g.evidence) : "None",
                 checked: g && (g.checked || body.checked) ? String(g.checked || body.checked) : "Not checked" }
    })
}
