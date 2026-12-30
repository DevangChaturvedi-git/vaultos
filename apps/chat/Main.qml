import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import VaultUI
import "limits.js" as Limits

Item {
    id: root

    property var backend: Backend     // the tests pass their own
    property var chatId: null         // null: not saved by the gateway yet
    property var stream: null         // the running answer, or null
    property int run: 0               // raised whenever the conversation changes; late replies are then ignored
    property string pending: ""       // text received but not shown yet
    property string notice: ""
    property string historyNotice: ""
    property string speed: ""
    property bool trimmed: false
    property bool loading: false
    readonly property bool busy: stream !== null
    readonly property bool tooLong: Limits.bytes(input.text) > Limits.MAX_BYTES

    ListModel { id: messages }        // role, content, note
    ListModel { id: chats }           // chatId, title

    Component.onCompleted: { loadChats(); input.forceActiveFocus() }
    Component.onDestruction: stop()

    function errorText(status, body, fallback) {
        return body && body.error ? body.error : fallback + (status ? " (" + status + ")" : "")
    }

    function loadChats() {
        backend.get("/api/chats", function (status, body) {
            if (status !== 200 || !Array.isArray(body)) {
                historyNotice = status === 404 ? "This release does not save chats yet."
                                               : errorText(status, body, "Saved chats could not be loaded")
                return
            }
            historyNotice = body.length ? "" : "No saved chats"
            chats.clear()
            for (var i = 0; i < body.length; i++)
                chats.append({ chatId: String(body[i].id), title: String(body[i].title || "Untitled chat") })
        })
    }

    function newChat() {
        stop()
        run++
        messages.clear()
        chatId = null
        notice = ""; speed = ""
        trimmed = false; loading = false
        input.forceActiveFocus()
    }

    function openChat(id) {
        newChat()
        loading = true
        var mine = run
        backend.get("/api/chats/" + encodeURIComponent(id), function (status, body) {
            if (mine !== run) return
            loading = false
            if (status !== 200 || !body || !Array.isArray(body.messages)) {
                notice = errorText(status, body, "This chat could not be opened")
                return
            }
            chatId = id
            for (var i = 0; i < body.messages.length; i++)
                messages.append({ role: String(body.messages[i].role), content: String(body.messages[i].content), note: "" })
            view.positionViewAtEnd()
        })
    }

    function deleteChat(id) {
        if (id === chatId) stop()
        backend.del("/api/chats/" + encodeURIComponent(id), function (status, body) {
            if (status !== 200) {
                notice = errorText(status, body, "The chat was not deleted")
                return
            }
            if (id === chatId) newChat()
            loadChats()
        })
    }

    function send() {
        var text = input.text.trim()
        if (!text || busy || loading || tooLong) return
        input.clear()
        messages.append({ role: "user", content: text, note: "" })
        ask()
    }

    function retry() {
        if (busy || loading) return
        var last = messages.count - 1
        if (last >= 0 && messages.get(last).role === "assistant") messages.remove(last)
        ask()
    }

    function ask() {
        var all = []
        for (var i = 0; i < messages.count; i++) {
            var m = messages.get(i)
            if (m.content) all.push({ role: m.role, content: m.content })
        }
        var sent = Limits.fit(all)
        trimmed = sent.length < all.length
        notice = ""; speed = ""; pending = ""
        messages.append({ role: "assistant", content: "", note: "" })
        view.positionViewAtEnd()

        var body = { messages: sent }     // without max_tokens the gateway uses the admin's limit
        if (chatId !== null) body.chat_id = chatId
        var mine = ++run, ended = false
        var handle = backend.stream("/api/chat", body, function (ev) {
            if (mine !== run) return
            if (ev.chat_id !== undefined) chatId = String(ev.chat_id)   // may come before the answer
            if (ev.t) pending += ev.t
            if (ev.done) {
                ended = true
                finish(ev.tokens > 0 ? "" : "The model returned an empty answer")
                speed = ev.tokens_per_second > 0
                        ? ev.tokens + " tokens, " + Number(ev.tokens_per_second).toFixed(1) + " tokens/s"
                        : "Speed: could not confirm"
                loadChats()
            }
        }, function (status, err) {
            if (mine !== run || ended) return
            ended = true
            finish("Answer incomplete")
            notice = err ? String(err) : "The answer ended early" + (status && status !== 200 ? " (" + status + ")" : "")
        })
        if (!ended) stream = handle     // an error can arrive before stream() returns
    }

    function show() {
        if (!pending) return
        var last = messages.count - 1
        var follow = view.atYEnd
        messages.setProperty(last, "content", messages.get(last).content + pending)
        pending = ""
        if (follow) view.positionViewAtEnd()
    }

    function finish(note) {
        show()
        messages.setProperty(messages.count - 1, "note", note)
        stream = null
        view.positionViewAtEnd()
    }

    function stop() {
        if (!stream) return
        var s = stream
        run++                           // ignore anything that still arrives
        finish("Stopped")
        s.cancel()
    }

    // Redraw at most 20 times a second: this is software rendering, next to a busy LLM.
    Timer { interval: 50; repeat: true; running: root.busy; onTriggered: root.show() }

    Rectangle { anchors.fill: parent; color: Theme.bg }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        Rectangle {
            Layout.fillHeight: true
            Layout.preferredWidth: 240 * Theme.scale
            color: Theme.surface

            ColumnLayout {
                anchors { fill: parent; margins: 12 }
                spacing: 8

                VButton { objectName: "newChat"; text: "New chat"; Layout.fillWidth: true; onClicked: root.newChat() }
                PlainText {
                    objectName: "historyNotice"
                    text: root.historyNotice
                    visible: text !== ""
                    color: Theme.muted
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                ListView {
                    objectName: "chatList"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    model: chats
                    ScrollBar.vertical: ScrollBar { }
                    delegate: ItemDelegate {
                        id: row
                        required property string chatId
                        required property string title
                        property bool confirming: false
                        width: ListView.view.width
                        height: Math.max(44, 36 * Theme.scale)
                        highlighted: chatId === root.chatId
                        Accessible.name: title
                        onClicked: root.openChat(chatId)
                        background: Rectangle {
                            radius: 6
                            color: row.highlighted || row.hovered ? Theme.bg : "transparent"
                            border { width: row.visualFocus ? 2 : 0; color: Theme.accent }
                        }
                        contentItem: RowLayout {
                            PlainText {
                                text: row.confirming ? "Delete?" : row.title
                                elide: Text.ElideRight
                                color: Theme.text
                                font.pixelSize: Theme.fontSmall
                                Layout.fillWidth: true
                            }
                            VButton {
                                text: row.confirming ? "Yes" : "Delete"
                                Accessible.name: row.confirming ? "Yes, delete " + row.title : "Delete " + row.title
                                visible: row.confirming || row.hovered || row.activeFocus || activeFocus
                                onClicked: row.confirming ? root.deleteChat(row.chatId) : row.confirming = true
                            }
                            VButton { text: "No"; visible: row.confirming; onClicked: row.confirming = false }
                        }
                    }
                }
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 16
            spacing: 10

            ListView {
                id: view
                objectName: "messages"
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 14
                model: messages
                ScrollBar.vertical: ScrollBar { }

                PlainText {
                    anchors.centerIn: parent
                    visible: messages.count === 0
                    text: root.loading ? "Opening chat" : "Ask the private LLM something"
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                }

                delegate: Column {
                    id: bubble
                    required property string role
                    required property string content
                    required property string note
                    required property int index
                    readonly property bool mine: role === "user"
                    width: ListView.view.width
                    spacing: 4

                    PlainText { text: bubble.mine ? "You" : "VaultOS LLM"; color: Theme.muted; font.pixelSize: Theme.fontSmall }
                    // LLM output is untrusted: plain text only, selectable, never a link.
                    TextEdit {
                        objectName: "content" + bubble.index
                        width: parent.width
                        readOnly: true
                        selectByMouse: true
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.Wrap
                        color: Theme.text
                        selectionColor: Theme.accent
                        font.pixelSize: Theme.fontBody
                        text: bubble.content || (root.busy && bubble.index === messages.count - 1 ? "Thinking" : "")
                    }
                    PlainText { visible: text !== ""; text: bubble.note; color: Theme.warn; font.pixelSize: Theme.fontSmall }
                }
            }

            RowLayout {
                visible: root.notice !== ""
                Layout.fillWidth: true
                PlainText {
                    objectName: "notice"
                    text: root.notice
                    color: Theme.bad
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                VButton {
                    objectName: "retry"
                    text: "Try again"
                    visible: !root.busy && messages.count > 0
                    onClicked: root.retry()
                }
            }

            PlainText {
                objectName: "status"
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                visible: text !== ""
                color: root.tooLong ? Theme.bad : Theme.muted
                font.pixelSize: Theme.fontSmall
                text: root.tooLong ? "This message is too long. The limit is " + Limits.MAX_BYTES + " bytes."
                      : [root.speed, root.trimmed ? "The start of this chat no longer fits, so the LLM does not see it." : ""]
                        .filter(function (s) { return s }).join("   ")
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 10
                ScrollView {
                    Layout.fillWidth: true
                    Layout.preferredHeight: Math.min(160, Math.max(48, input.implicitHeight))
                    TextArea {
                        id: input
                        objectName: "input"
                        placeholderText: "Message"
                        Accessible.name: "Message"
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.Wrap
                        color: Theme.text
                        placeholderTextColor: Theme.muted
                        font.pixelSize: Theme.fontBody
                        KeyNavigation.priority: KeyNavigation.BeforeItem
                        KeyNavigation.tab: sendButton
                        background: Rectangle {
                            color: Theme.surface
                            radius: 8
                            border { width: input.activeFocus ? 2 : 1; color: input.activeFocus ? Theme.accent : Theme.muted }
                        }
                        Keys.onPressed: function (e) {   // Enter sends, Shift+Enter makes a new line
                            if ((e.key === Qt.Key_Return || e.key === Qt.Key_Enter) && !(e.modifiers & Qt.ShiftModifier)) {
                                e.accepted = true
                                root.send()
                            } else if (e.key === Qt.Key_Escape && root.busy) {
                                e.accepted = true
                                root.stop()
                            }
                        }
                    }
                }
                VButton {
                    id: sendButton
                    objectName: "send"
                    text: root.busy ? "Stop" : "Send"
                    enabled: root.busy || (input.text.trim() !== "" && !root.tooLong && !root.loading)
                    onClicked: root.busy ? root.stop() : root.send()
                }
            }
        }
    }
}
