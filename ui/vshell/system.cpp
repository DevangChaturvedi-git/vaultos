#include "system.h"
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QJSEngine>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QPointer>
#include <QtQml>
#include <memory>
#include "http.h"
#ifdef VAULTOS_DEV
#include <QProcess>
#include <unistd.h>
#endif

System::System(const QString &dir, QObject *parent) : QObject(parent), appsDir(dir)
{
    // The same order and user ids as services/internal/desktop.
    int uid = 2001;
    for (const auto *id : { "chat", "security", "attacklab", "activity", "monitor", "settings", "console" }) {
        QFile f(dir + '/' + id + "/app.json");
        const auto o = f.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(f.readAll()).object() : QJsonObject();
        const auto def = o.value("default_size").toArray(), min = o.value("min_size").toArray();
        if (!o.isEmpty())
            m_apps.append(QVariantMap { { "id", id }, { "name", o.value("name").toString() }, { "icon", o.value("icon").toString() },
                { "adminOnly", o.value("admin_only").toBool() }, { "uid", uid },
                { "width", def.at(0).toInt(900) }, { "height", def.at(1).toInt(640) },
                { "minWidth", min.at(0).toInt(480) }, { "minHeight", min.at(1).toInt(320) } });
        uid++;
    }
    connect(&m_timer, &QTimer::timeout, this, &System::poll);
    // Notice an expired session even when no app is open.
    m_session.setInterval(20000);
    connect(&m_session, &QTimer::timeout, this, [this] {
        // Only real input keeps the session alive; the gateway ignores everything else on this socket.
        m_active = m_input.isValid() && m_input.elapsed() < m_session.interval() + 1000;
        gateway("GET", "/api/me", {}, [this](int status, QJsonObject, QByteArray) { if (status == 401) forget(); });
        m_active = false;
    });
    m_idle.setSingleShot(true);
    m_idle.setInterval(LockAfterMs);
#ifdef VAULTOS_DEV
    if (const int ms = qEnvironmentVariableIntValue("VSHELL_TEST_IDLE_MS"))
        m_idle.setInterval(ms);
#endif
    connect(&m_idle, &QTimer::timeout, this, &System::idle);
    m_input.start();
    m_idle.start();
}

bool System::eventFilter(QObject *o, QEvent *e)
{
    switch (e->type()) {
    case QEvent::KeyPress: case QEvent::MouseMove: case QEvent::MouseButtonPress: case QEvent::Wheel:
    case QEvent::TabletMove: case QEvent::TabletPress: case QEvent::TouchBegin:
        if (e->spontaneous()) {
            m_input.restart();
            m_idle.start();
        }
        break;
    default:
        break;
    }
    return QObject::eventFilter(o, e);
}

void System::start() { poll(); m_timer.start(400); }

QString System::appForUser(int uid) const
{
    for (const auto &a : m_apps)
        if (a.toMap().value("uid").toInt() == uid)
            return a.toMap().value("id").toString();
    return {};
}

void System::control(QJsonObject req, std::function<void(QJsonObject)> done)
{
    auto *s = new QLocalSocket(this);
    auto buf = std::make_shared<QByteArray>();
    auto finished = std::make_shared<bool>(false);
    auto finish = [s, buf, finished, done] {
        if (*finished)
            return;
        *finished = true;
        *buf += s->readAll();
        s->deleteLater();
        const auto d = QJsonDocument::fromJson(*buf);
        if (done)
            done(d.isObject() ? d.object() : QJsonObject { { "error", "the system did not answer" } });
    };
    connect(s, &QLocalSocket::connected, s, [s, req] { s->write(QJsonDocument(req).toJson(QJsonDocument::Compact) + '\n'); });
    connect(s, &QLocalSocket::readyRead, s, [s, buf, finish] {
        *buf += s->readAll();
        if (buf->endsWith('\n'))
            finish();
    });
    connect(s, &QLocalSocket::disconnected, s, finish);
    connect(s, &QLocalSocket::errorOccurred, s, finish);
    QTimer::singleShot(0, s, [s, p = shellSocket] { s->connectToServer(p); });
}

void System::poll()
{
    if (m_polling)
        return;
    m_polling = true;
    control({ { "cmd", "boot" } }, [this](QJsonObject o) {
        m_polling = false;
        const bool ok = o.contains("state");
        if (const auto a = o.value("ask").toString(); !a.isEmpty()) {
            m_ask = a;
            emit askChanged();
        }
        o.remove("ask");
        const auto old = m_boot;
        if (ok)
            m_boot = o;
        const bool was = m_answering;
        m_answering = ok;
        if (ok && o.value("state").toString() != "running" && loggedIn())
            forget();
        // Often while starting, rarely on a quiet desktop.
        const bool desktop = state() == "running" && loggedIn();
        m_timer.setInterval(desktop ? 3000 : 400);
        if (desktop)
            refreshPrefs(); // Settings may have changed the look: bar, dock and window frames follow within seconds
        if (was != ok || old != m_boot)
            emit changed();
    });
}

void System::reply(QJSValue cb, const QJsonObject &o)
{
    if (cb.isCallable() && qjsEngine(this))
        cb.call({ qjsEngine(this)->toScriptValue(o.toVariantMap()) });
}

void System::setup(const QString &pin, const QString &user, const QString &password, QJSValue cb)
{
    control({ { "cmd", "setup" }, { "pin", pin }, { "user", user }, { "password", password } }, [this, cb](QJsonObject o) { poll(); reply(cb, o); });
}

void System::unlock(const QString &pin, bool ack, const QString &newPin, QJSValue cb)
{
    control({ { "cmd", "unlock" }, { "pin", pin }, { "ack", ack }, { "new_pin", newPin } }, [this, cb](QJsonObject o) { poll(); reply(cb, o); });
}

void System::gateway(const QByteArray &method, const QByteArray &path, const QByteArray &body,
                     std::function<void(int, QJsonObject, QByteArray)> done)
{
    auto *s = new QLocalSocket;
    auto *c = new HttpCall(s, method, path, path == "/api/login" ? QByteArray() : m_token, body, false, this);
    if (m_active)
        c->addHeader("X-VaultOS-Active: 1");
    QPointer<HttpCall> cp(c);
    c->onDone = [cp, done](int status, const QByteArray &b, const QString &error) {
        auto o = QJsonDocument::fromJson(b).object();
        if (status == 0)
            o = { { "error", error } };
        if (done)
            done(status, o, cp ? cp->cookie : QByteArray());
    };
    connect(s, &QLocalSocket::connected, c, &HttpCall::start);
    connect(s, &QLocalSocket::disconnected, c, &HttpCall::closed);
    // The login screen can appear a moment before the service listens. Nothing has been sent then, so try again for ten seconds.
    connect(s, &QLocalSocket::errorOccurred, c, [c, s, p = appSocket, tries = 0](auto e) mutable {
        if ((e == QLocalSocket::ServerNotFoundError || e == QLocalSocket::ConnectionRefusedError) && ++tries <= 50)
            QTimer::singleShot(200, c, [s, p] { s->connectToServer(p); });
        else if (e != QLocalSocket::PeerClosedError)
            c->abort("the login service did not answer");
    });
    QTimer::singleShot(30000, c, [c] { c->abort("no answer in time"); });
    QTimer::singleShot(0, s, [s, p = appSocket] { s->connectToServer(p); });
}

void System::login(const QString &user, const QString &password, QJSValue cb)
{
    const auto body = QJsonDocument(QJsonObject { { "user", user }, { "password", password } }).toJson(QJsonDocument::Compact);
    gateway("POST", "/api/login", body, [this, cb](int status, QJsonObject o, QByteArray cookie) {
        if (status == 200 && !cookie.isEmpty()) {
            // Unlocking a locked desktop: the apps still hold the first session, so keep that one if it
            // is alive and end the new one. Otherwise start fresh, with the apps closed.
            if (!m_token.isEmpty() && o.value("user").toString() == m_user) {
                gateway("GET", "/api/me", {}, [this, cookie, o, cb](int st, QJsonObject, QByteArray) {
                    const auto old = m_token;
                    if (st == 200) {
                        m_token = cookie;
                        gateway("POST", "/api/logout", "{}", {});
                        m_token = old;
                    } else {
                        forget();
                        m_token = cookie;
                        m_user = o.value("user").toString();
                        m_role = o.value("role").toString();
                        m_session.start();
                        emit sessionChanged();
                    }
                    reply(cb, o);
                });
                return;
            }
            m_token = cookie;
            m_user = o.value("user").toString();
            m_role = o.value("role").toString();
            m_session.start();
            emit sessionChanged();
            refreshPrefs();
        } else if (!o.contains("error")) {
            o.insert("error", "login failed");
        }
        reply(cb, o);
    });
}

void System::forget()
{
    if (m_token.isEmpty())
        return;
    m_token.clear();
    m_user.clear();
    m_role.clear();
    m_session.stop();
    control({ { "cmd", "close-apps" } }, {});
    emit sessionChanged();
}

void System::logout()
{
    if (!m_token.isEmpty())
        gateway("POST", "/api/logout", "{}", {});
    forget();
}

void System::refreshPrefs()
{
    gateway("GET", "/api/me/prefs", {}, [this](int status, QJsonObject o, QByteArray) {
        if (status != 200)
            return;
        const bool dark = o.value("dark").toBool(true);
        const double scale = qBound(1.0, o.value("scale").toDouble(1), 1.5);
        if (dark == m_dark && scale == m_scale)
            return;
        m_dark = dark;
        m_scale = scale;
        emit prefsChanged();
    });
}

void System::launch(const QString &app, QJSValue cb)
{
#ifdef VAULTOS_DEV
    if (!devVapp.isEmpty()) { // test build only: no users or sandboxes, just the same program
        int p[2];
        if (pipe(p) == 0) {
            [[maybe_unused]] auto n = write(p[1], m_token.constData(), size_t(m_token.size()));
            close(p[1]);
            auto *q = new QProcess(this);
            q->setProcessChannelMode(QProcess::ForwardedChannels);
            q->setChildProcessModifier([fd = p[0]] { dup2(fd, 3); });
            auto env = QProcessEnvironment::systemEnvironment();
            env.insert("QT_QPA_PLATFORM", "wayland");
            q->setProcessEnvironment(env);
            q->start(devVapp, { "--app", appsDir + '/' + app, "--ui", devUi, "--socket", appSocket });
            close(p[0]);
        }
        reply(cb, { { "ok", true } });
        return;
    }
#endif
    control({ { "cmd", "launch" }, { "app", app }, { "token", QString::fromLatin1(m_token) } }, [this, cb](QJsonObject o) { reply(cb, o); });
}
