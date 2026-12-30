.pragma library
// The gateway refuses more than this (gateway.go: maxPrompt, maxMessages). It counts UTF-8 bytes.
var MAX_BYTES = 8000
var MAX_MESSAGES = 32

function bytes(s) {
    var n = 0
    for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i)
        if (c < 0x80) n += 1
        else if (c < 0x800) n += 2
        else if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.length) { n += 4; i++ }
        else n += 3
    }
    return n
}

// The newest messages that fit, starting with a user message.
function fit(messages) {
    var used = 0, from = messages.length
    while (from > 0 && messages.length - from < MAX_MESSAGES) {
        var n = bytes(messages[from - 1].content)
        if (used + n > MAX_BYTES) break
        used += n
        from--
    }
    while (from < messages.length && messages[from].role !== "user") from++
    return messages.slice(from)
}
