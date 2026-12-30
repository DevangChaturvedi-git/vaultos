import QtQuick
import QtTest
import ".." as Chat
import "../limits.js" as Limits

TestCase {
    id: t
    name: "Chat"
    when: windowShown
    width: 1000; height: 700
    visible: true

    property var app
    property var calls          // every backend call, in order
    property var live           // the last stream
    property var chatsReply     // [status, body] for GET /api/chats

    QtObject {
        id: fake
        function get(path, cb) {
            t.calls.push({ m: "GET", path: path, cb: cb })
            if (path === "/api/chats") cb(t.chatsReply[0], t.chatsReply[1])
        }
        function del(path, cb) { t.calls.push({ m: "DELETE", path: path, cb: cb }) }
        function stream(path, body, ev, end) {
            t.live = { path: path, body: body, ev: ev, end: end, cancelled: false }
            var mine = t.live
            return { cancel: function () { mine.cancelled = true; mine.end(0, "cancelled") } }
        }
    }
    Component { id: comp; Chat.Main { width: 1000; height: 700; backend: fake } }

    function init() {
        calls = []; live = null; chatsReply = [404, { error: "not found" }]
        app = createTemporaryObject(comp, t)
        verify(app)
        waitForRendering(app)
    }
    function el(n) { var x = findChild(app, n); verify(x, n); return x }
    function ask(s) { el("input").text = s; mouseClick(el("send")) }
    function content(i) { return el("messages").model.get(i).content }

    function test_stream_and_speed() {
        ask("hello")
        compare(live.path, "/api/chat")
        compare(JSON.stringify(live.body), '{"messages":[{"role":"user","content":"hello"}]}')
        compare(el("send").text, "Stop")
        live.ev({ t: "Hi " }); live.ev({ t: "there" })
        tryCompare(el("content1"), "text", "Hi there")
        live.ev({ done: true, tokens: 2, tokens_per_second: 39.42, seconds: 1 })
        compare(el("status").text, "2 tokens, 39.4 tokens/s")
        compare(app.busy, false)
        live.end(200, "")
        compare(el("notice").text, "")
        ask("again")
        compare(live.body.messages.length, 3)
        compare(live.body.messages[1].content, "Hi there")
    }

    function test_missing_speed_is_not_invented() {
        ask("x")
        live.ev({ t: "y" }); live.ev({ done: true, tokens: 1 })
        compare(el("status").text, "Speed: could not confirm")
    }

    function test_stop_ignores_late_text() {
        ask("count")
        live.ev({ t: "1 2" })
        mouseClick(el("send"))
        verify(live.cancelled)
        live.ev({ t: " LATE" })
        wait(80)
        compare(content(1), "1 2")
        compare(el("messages").model.get(1).note, "Stopped")
        compare(el("notice").text, "")
    }

    function test_stopped_first_answer_stays_in_the_same_chat() {
        ask("one")
        live.ev({ chat_id: "7" }); live.ev({ t: "a" })
        mouseClick(el("send"))
        compare(app.busy, false)
        ask("two")
        compare(live.body.chat_id, "7")
    }

    function test_error_and_retry() {
        ask("q")
        live.end(429, "rate limit: too many requests this minute")
        compare(el("notice").text, "rate limit: too many requests this minute")
        compare(app.busy, false)
        mouseClick(el("retry"))
        compare(el("messages").model.count, 2)
        compare(live.body.messages.length, 1)
    }

    function test_broken_stream_is_not_shown_as_complete() {
        ask("q"); live.ev({ t: "half" }); live.end(200, "")
        compare(el("messages").model.get(1).note, "Answer incomplete")
        compare(el("notice").text, "The answer ended early")
    }

    function test_model_output_stays_plain_text() {
        var bad = '<b>x</b> <a href="https://example.com">l</a> **y**'
        ask("q"); live.ev({ t: bad }); live.ev({ done: true, tokens: 1, tokens_per_second: 1 })
        compare(el("content1").text, bad)
        compare(el("content1").textFormat, TextEdit.PlainText)
        compare(el("content1").linkAt(30, 5), "")
    }

    function test_history_open_and_delete() {
        chatsReply = [200, [{ id: 12, title: "Old chat", updated: "", messages: 2 }]]
        app.loadChats()
        compare(el("chatList").count, 1)
        app.openChat("12")
        var c = calls[calls.length - 1]
        compare(c.path, "/api/chats/12")
        c.cb(200, { id: 12, title: "Old chat", messages: [{ role: "user", content: "a" }, { role: "assistant", content: "b" }] })
        compare(content(1), "b")
        ask("more")
        compare(live.body.chat_id, "12")
        app.deleteChat("12")
        verify(live.cancelled)
        c = calls[calls.length - 1]
        compare(c.m, "DELETE")
        c.cb(500, { error: "disk error" })
        compare(el("notice").text, "disk error")
        verify(el("messages").model.count > 0)
        c.cb(200, { ok: true })
        compare(el("messages").model.count, 0)
    }

    function test_slow_open_does_not_overwrite_new_chat() {
        app.openChat("1")
        var c = calls[calls.length - 1]
        app.newChat()
        c.cb(200, { messages: [{ role: "user", content: "old" }] })
        compare(el("messages").model.count, 0)
    }

    function test_no_history_support_is_said() {
        compare(el("historyNotice").text, "This release does not save chats yet.")
    }

    function test_keyboard() {
        var i = el("input")
        i.forceActiveFocus()
        i.text = "hi"
        i.cursorPosition = 2
        keyClick(Qt.Key_Return, Qt.ShiftModifier)
        compare(live, null)
        verify(i.text.length > 2)
        keyClick(Qt.Key_Return)
        verify(live)
        keyClick(Qt.Key_Escape)
        verify(live.cancelled)
    }

    function test_limits() {
        compare(Limits.bytes("aé€😀"), 10)
        var m = []
        for (var k = 0; k < 40; k++) m.push({ role: k % 2 ? "assistant" : "user", content: "x" })
        var f = Limits.fit(m)
        verify(f.length <= 32); compare(f[0].role, "user"); compare(f[f.length - 1], m[39])
        var long = "x".repeat(7000)
        compare(Limits.fit([{ role: "user", content: long }, { role: "assistant", content: long }, { role: "user", content: "q" }]).length, 1)
        el("input").text = "€".repeat(3000)
        verify(app.tooLong); verify(!el("send").enabled)
        app.send()
        compare(live, null)
    }

    function test_screenshot() {
        chatsReply = [200, [{ id: 1, title: "Trip plan", messages: 2 }]]
        app.loadChats()
        ask("What is 17 times 23?")
        live.ev({ t: "17 times 23 is 391." }); live.ev({ done: true, tokens: 9, tokens_per_second: 39.4 })
        waitForRendering(app)
        grabImage(app).save("build/chat.png")
    }
}
