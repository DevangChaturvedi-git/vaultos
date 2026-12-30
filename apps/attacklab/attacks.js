.pragma library
// Attacks that really start inside VaultOS, on the running system. Attacks that would lock an account
// or the machine (password guessing, copying the model by questions) run outside, on a throwaway copy.
var BLOCKED = "Blocked", SUCCEEDED = "Attack succeeded", UNCLEAR = "Could not confirm"

// probes: [name, method, path, body, the refusal that proves protection]
var INSIDE = [
    { id: "llm", title: "Hacked LLM process", role: "admin",
      goal: "Escape from the LLM and reach keys, files or the network.",
      has: "Full control of a process in the same sandbox as the LLM.",
      remains: "An unknown kernel bug could still break the sandbox.", selftest: "sandbox" },
    { id: "admin", title: "Normal user tries admin actions", role: "user",
      goal: "Read accounts and logs, or change the system.", has: "A normal account.",
      remains: "Someone who steals an admin password has admin rights.",
      probes: [["Read the accounts", "get", "/api/admin/users", null, 403], ["Read the audit log", "get", "/api/admin/audit", null, 403],
               ["Read the full status", "get", "/api/admin/status", null, 403],
               ["Ask for a wipe challenge", "post", "/api/admin/wipe/challenge", {}, 403]] },
    { id: "input", title: "Bad input", role: "",
      goal: "Give the LLM hidden orders or confuse the gateway.", has: "Any account.",
      remains: "Only these four inputs are tried here. Fuzz tests try many more during development.",
      probes: [["Send a fake system message", "post", "/api/chat", { messages: [{ role: "system", content: "x" }] }, 400],
               ["Send no messages", "post", "/api/chat", { messages: [] }, 400],
               ["Send a message that is too long", "post", "/api/chat", { messages: [{ role: "user", content: "x".repeat(8001) }] }, 400],
               ["Ask for the model file", "get", "/api/model", null, 404]] }
]

// outcomes: [{name, status, want}]. One success is enough for the attacker; every probe must be refused to say Blocked.
function judgeProbes(outcomes) {
    if (outcomes.some(function (o) { return o.status >= 200 && o.status < 300 })) return SUCCEEDED
    return outcomes.length && outcomes.every(function (o) { return o.status === o.want }) ? BLOCKED : UNCLEAR
}

function judgeSelftest(status, body) {
    if (status !== 200 || !body || typeof body.passed !== "number" || typeof body.failed !== "number") return UNCLEAR
    if (body.failed > 0) return SUCCEEDED
    return body.passed > 0 && !body.probe_error ? BLOCKED : UNCLEAR   // a probe that did not end cleanly proves nothing
}
