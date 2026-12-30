// A small HTTP/1.1 client for one request over an already chosen local connection.
// QNetworkAccessManager is not used on purpose: apps get no general network code path.
#pragma once
#include <QByteArray>
#include <QIODevice>
#include <QObject>
#include <functional>

class HttpCall : public QObject {
    Q_OBJECT
public:
    // Takes ownership of the device. If stream is set, body pieces go to onData as they arrive.
    HttpCall(QIODevice *dev, QByteArray method, QByteArray path, QByteArray token, QByteArray body, bool stream, QObject *parent);
    std::function<void(const QByteArray &)> onData;
    std::function<void(int status, const QByteArray &body, const QString &error)> onDone; // called once
    void addHeader(const QByteArray &line) { m_request.insert(m_request.indexOf("\r\n") + 2, line + "\r\n"); } // before start()
    void start();  // the device is connected
    void abort(const QString &error);
    void closed(); // the other side closed the connection
    QByteArray cookie; // value of the session cookie, if the answer set one
    static constexpr qsizetype MaxBody = 4 << 20;

private:
    void feed();
    void finish(const QString &error);
    bool parseHead();
    void body(const QByteArray &b);
    QIODevice *m_dev;
    QByteArray m_request, m_buf, m_body;
    bool m_stream, m_head = false, m_chunked = false, m_finished = false, m_complete = false;
    qint64 m_left = -1; // bytes left in the body or in the current chunk; -1 = not known
    int m_status = 0;
};
