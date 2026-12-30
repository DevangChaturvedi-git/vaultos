#pragma once
#include <QJSValue>
#include <QObject>
#include <QPointer>
#include "http.h"

// How to reach the gateway: the local socket in the image, or TLS with a pinned certificate in the Mac dev build.
struct Endpoint {
    QString socket;
    QString host;
    int port = 0;
    QByteArray fingerprint; // hex SHA-256 of the certificate
};

class Prefs : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool dark MEMBER dark NOTIFY changed)
    Q_PROPERTY(double scale MEMBER scale NOTIFY changed)
public:
    using QObject::QObject;
    bool dark = true;
    double scale = 1;
signals:
    void changed();
};

class Session : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString user MEMBER user NOTIFY changed)
    Q_PROPERTY(QString role MEMBER role NOTIFY changed)
    Q_PROPERTY(bool expired MEMBER expired NOTIFY changed)
public:
    using QObject::QObject;
    QString user, role;
    bool expired = false;
signals:
    void changed();
};

class Stream : public QObject {
    Q_OBJECT
public:
    using QObject::QObject;
    QPointer<HttpCall> call;
    QByteArray buf;
    bool ended = false;
    Q_INVOKABLE void cancel();
};

class Backend : public QObject {
    Q_OBJECT
public:
    Backend(Endpoint ep, QByteArray token, QObject *parent = nullptr);
    Session session;
    Prefs prefs;
    QByteArray token;

    Q_INVOKABLE void get(const QString &path, QJSValue cb) { request("GET", path, {}, cb); }
    Q_INVOKABLE void post(const QString &path, QJSValue body, QJSValue cb) { request("POST", path, body, cb); }
    Q_INVOKABLE void put(const QString &path, QJSValue body, QJSValue cb) { request("PUT", path, body, cb); }
    Q_INVOKABLE void del(const QString &path, QJSValue cb) { request("DELETE", path, {}, cb); }
    Q_INVOKABLE QObject *stream(const QString &path, QJSValue body, QJSValue onEvent, QJSValue onEnd);

    void loadSession();
    void loadPrefs();
    static constexpr int TimeoutMs = 30000;

private:
    void request(const QByteArray &method, const QString &path, QJSValue body, QJSValue cb);
    HttpCall *open(const QByteArray &method, const QString &path, const QByteArray &body, bool stream);
    void applyPrefs(const QByteArray &json);
    void answer(QJSValue cb, int status, const QByteArray &body, const QString &error);
    QByteArray encode(const QJSValue &v);
    Endpoint m_ep;
};
