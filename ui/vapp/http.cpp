#include "http.h"

HttpCall::HttpCall(QIODevice *dev, QByteArray method, QByteArray path, QByteArray token, QByteArray body, bool stream, QObject *parent)
    : QObject(parent), m_dev(dev), m_stream(stream)
{
    dev->setParent(this);
    m_request = method + " " + path + " HTTP/1.1\r\nHost: vaultos\r\nConnection: close\r\nX-VaultOS: 1\r\n";
    if (!token.isEmpty())
        m_request += "Cookie: vs=" + token + "\r\n";
    if (method != "GET")
        m_request += "Content-Type: application/json\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n";
    m_request += "\r\n" + body;
    connect(dev, &QIODevice::readyRead, this, &HttpCall::feed);
}

void HttpCall::start() { m_dev->write(m_request); m_request.clear(); }

void HttpCall::abort(const QString &error) { finish(error); }

void HttpCall::finish(const QString &error)
{
    if (m_finished)
        return;
    m_finished = true;
    m_dev->disconnect(this);
    m_dev->close();
    if (onDone)
        onDone(error.isEmpty() ? m_status : (m_head ? m_status : 0), m_body, error);
    deleteLater();
}

bool HttpCall::parseHead()
{
    const auto end = m_buf.indexOf("\r\n\r\n");
    if (end < 0) {
        if (m_buf.size() > 32768)
            finish("answer header too long");
        return false;
    }
    const auto lines = m_buf.left(end).split('\n');
    m_buf.remove(0, end + 4);
    const auto first = lines.value(0).split(' ');
    m_status = first.value(1).toInt();
    if (!first.value(0).startsWith("HTTP/1.") || m_status < 100) {
        finish("not an HTTP answer");
        return false;
    }
    for (int i = 1; i < lines.size(); i++) {
        const auto c = lines[i].indexOf(':');
        const auto k = lines[i].left(c).trimmed().toLower(), v = lines[i].mid(c + 1).trimmed();
        if (k == "content-length")
            m_left = v.toLongLong();
        else if (k == "transfer-encoding" && v.toLower() == "chunked")
            m_chunked = true;
        else if (k == "set-cookie" && v.startsWith("vs="))
            cookie = v.mid(3, v.indexOf(';') < 0 ? -1 : v.indexOf(';') - 3);
    }
    if (m_chunked)
        m_left = 0;
    m_head = true;
    return true;
}

void HttpCall::body(const QByteArray &b)
{
    if (m_stream && m_status == 200) {
        if (onData)
            onData(b);
        return;
    }
    m_body += b;
    if (m_body.size() > MaxBody)
        finish("answer too large");
}

void HttpCall::feed()
{
    m_buf += m_dev->readAll();
    if (!m_head && !parseHead())
        return;
    while (!m_finished) {
        if (!m_chunked) {
            const auto n = m_left < 0 ? m_buf.size() : qMin<qint64>(m_left, m_buf.size());
            const auto part = m_buf.left(n);
            m_buf.remove(0, n);
            if (m_left >= 0)
                m_left -= n;
            if (n)
                body(part);
            if (m_left == 0)
                finish({});
            return;
        }
        if (m_left > 0) { // inside a chunk
            const auto n = qMin<qint64>(m_left, m_buf.size());
            if (!n)
                return;
            const auto part = m_buf.left(n);
            m_buf.remove(0, n);
            m_left -= n;
            body(part);
            if (m_left == 0)
                m_left = -2; // the line end after the chunk
            continue;
        }
        const auto nl = m_buf.indexOf("\r\n");
        if (nl < 0) {
            if (m_buf.size() > 1024)
                finish("bad answer");
            return;
        }
        const auto line = m_buf.left(nl);
        m_buf.remove(0, nl + 2);
        if (m_left == -2) {
            m_left = 0;
            continue;
        }
        bool ok = false;
        const auto size = line.split(';').value(0).trimmed().toLongLong(&ok, 16);
        if (!ok || size < 0 || size > (64 << 20))
            finish("bad answer");
        else if (size == 0)
            finish({});
        else
            m_left = size;
    }
}

void HttpCall::closed()
{
    feed();
    if (!m_finished)
        finish(m_head && !m_chunked && m_left < 0 ? QString() : QStringLiteral("the connection was lost"));
}
