#include "backend.h"
#include <QJSEngine>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTimer>
#include <QtQml>
#ifdef VAULTOS_DEV
#include <QCryptographicHash>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslSocket>
#endif

void Stream::cancel()
{
    if (ended)
        return;
    ended = true;
    if (call)
        call->abort("cancelled");
}

Backend::Backend(Endpoint ep, QByteArray t, QObject *parent) : QObject(parent), token(t), m_ep(ep) {}

QByteArray Backend::encode(const QJSValue &v)
{
    if (v.isUndefined() || v.isNull())
        return "{}";
    return QJsonDocument::fromVariant(v.toVariant()).toJson(QJsonDocument::Compact);
}

// The script engine reads the JSON itself, so that the app gets real objects and arrays. Values converted
// from Qt types are not: Array.isArray() is false for them since Qt 6.5. Null if it is not valid JSON.
static QJSValue parseJson(QJSEngine *e, const QByteArray &json)
{
    if (QJsonDocument::fromJson(json).isNull())
        return QJSValue(QJSValue::NullValue);
    const auto v = e->globalObject().property("JSON").property("parse").call({ QString::fromUtf8(json) });
    return v.isError() ? QJSValue(QJSValue::NullValue) : v;
}

HttpCall *Backend::open(const QByteArray &method, const QString &path, const QByteArray &body, bool stream)
{
    const auto p = path.toUtf8();
    bool ok = p.startsWith("/api/") && !p.contains("..");
    for (char c : p)
        ok = ok && c > ' ' && c < 127;
    if (!ok)
        return nullptr;
#ifdef VAULTOS_DEV
    if (m_ep.socket.isEmpty()) {
        auto *s = new QSslSocket;
        auto cfg = QSslConfiguration::defaultConfiguration();
        cfg.setProtocol(QSsl::TlsV1_3OrLater);
        cfg.setPeerVerifyMode(QSslSocket::QueryPeer); // our certificate is self-signed: it is checked by fingerprint below
        s->setSslConfiguration(cfg);
        auto *c = new HttpCall(s, method, p, token, body, stream, this);
        connect(s, &QSslSocket::sslErrors, s, [s](const QList<QSslError> &) { s->ignoreSslErrors(); });
        connect(s, &QSslSocket::encrypted, c, [this, s, c] {
            if (s->peerCertificate().digest(QCryptographicHash::Sha256).toHex() != m_ep.fingerprint)
                c->abort("the certificate fingerprint is not the expected one");
            else
                c->start();
        });
        connect(s, &QSslSocket::disconnected, c, &HttpCall::closed);
        connect(s, &QSslSocket::errorOccurred, c, [c, s](auto e) { if (e != QAbstractSocket::RemoteHostClosedError) c->abort(s->errorString()); });
        s->connectToHostEncrypted(m_ep.host, quint16(m_ep.port));
        return c;
    }
#endif
    auto *s = new QLocalSocket;
    auto *c = new HttpCall(s, method, p, token, body, stream, this);
    connect(s, &QLocalSocket::connected, c, &HttpCall::start);
    connect(s, &QLocalSocket::disconnected, c, &HttpCall::closed);
    connect(s, &QLocalSocket::errorOccurred, c, [c](auto e) { if (e != QLocalSocket::PeerClosedError) c->abort("the system service did not answer"); });
    // Connect only after the caller has set its callbacks: a local connection can fail at once.
    QTimer::singleShot(0, s, [s, path = m_ep.socket] { s->connectToServer(path); });
    return c;
}

void Backend::answer(QJSValue cb, int status, const QByteArray &body, const QString &error)
{
    if (status == 401 && !session.expired) {
        session.expired = true;
        emit session.changed();
    }
    if (!cb.isCallable())
        return;
    auto *e = qjsEngine(this);
    if (!e)
        return;
    QJSValue v = parseJson(e, body);
    if (!error.isEmpty() && (v.isNull() || status == 0)) {
        v = e->newObject();
        v.setProperty("error", error);
    }
    const auto r = cb.call({ status, v });
    if (r.isError())
        qWarning("app error: %s", qPrintable(r.toString()));
}

void Backend::request(const QByteArray &method, const QString &path, QJSValue body, QJSValue cb)
{
    const auto data = method == "GET" ? QByteArray() : encode(body);
    auto *c = open(method, path, data, false);
    if (!c) {
        QTimer::singleShot(0, this, [this, cb] { answer(cb, 0, {}, "this path is not allowed"); });
        return;
    }
    QTimer::singleShot(TimeoutMs, c, [c] { c->abort("no answer in time"); });
    const bool isPrefs = method == "PUT" && path == "/api/me/prefs";
    c->onDone = [this, cb, isPrefs](int status, const QByteArray &b, const QString &error) {
        if (isPrefs && status == 200)
            applyPrefs(b);
        answer(cb, status, b, error);
    };
}

QObject *Backend::stream(const QString &path, QJSValue body, QJSValue onEvent, QJSValue onEnd)
{
    auto *s = new Stream; // owned by the script that holds it
    QJSEngine::setObjectOwnership(s, QJSEngine::JavaScriptOwnership);
    QPointer<Stream> sp(s);
    auto *c = open("POST", path, encode(body), true);
    if (!c) {
        QTimer::singleShot(0, this, [onEnd]() mutable { onEnd.call({ 0, "this path is not allowed" }); });
        return s;
    }
    s->call = c;
    auto buf = std::make_shared<QByteArray>();
    auto over = [sp] { return sp && sp->ended; };
    c->onData = [this, buf, onEvent, over](const QByteArray &d) mutable {
        *buf += d;
        qsizetype n;
        while (!over() && (n = buf->indexOf("\n\n")) >= 0) {
            const auto ev = buf->left(n);
            buf->remove(0, n + 2);
            if (!ev.startsWith("data: "))
                continue;
            auto *e = qjsEngine(this);
            const auto v = e ? parseJson(e, ev.mid(6)) : QJSValue();
            if (v.isObject() && !v.isArray() && onEvent.isCallable())
                onEvent.call({ v });
        }
    };
    c->onDone = [this, sp, onEnd, over](int status, const QByteArray &b, const QString &error) mutable {
        if (over())
            return;
        if (sp)
            sp->ended = true;
        if (status == 401 && !session.expired) {
            session.expired = true;
            emit session.changed();
        }
        QString err = error;
        if (status != 200 && err.isEmpty())
            err = QJsonDocument::fromJson(b).object().value("error").toString("the answer failed");
        if (onEnd.isCallable())
            onEnd.call({ status, err.isEmpty() ? QJSValue(QJSValue::NullValue) : QJSValue(err) });
    };
    return s;
}

void Backend::applyPrefs(const QByteArray &json)
{
    const auto o = QJsonDocument::fromJson(json).object();
    if (!o.value("dark").isBool() || !o.value("scale").isDouble())
        return;
    prefs.dark = o.value("dark").toBool();
    prefs.scale = qBound(1.0, o.value("scale").toDouble(), 1.5);
    emit prefs.changed();
}

void Backend::loadPrefs()
{
    auto *c = open("GET", "/api/me/prefs", {}, false);
    c->onDone = [this](int status, const QByteArray &b, const QString &) { if (status == 200) applyPrefs(b); };
}

void Backend::loadSession()
{
    auto *c = open("GET", "/api/me", {}, false);
    c->onDone = [this](int status, const QByteArray &b, const QString &) {
        const auto o = QJsonDocument::fromJson(b).object();
        session.expired = status == 401;
        if (status == 200) {
            session.user = o.value("user").toString();
            session.role = o.value("role").toString();
        }
        emit session.changed();
    };
}
