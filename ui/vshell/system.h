// System: everything the shell's screens know and may ask for. It talks to PID 1 over the
// shell socket and to the gateway over the app socket. The login token stays in here and is
// never visible to QML or to another app.
#pragma once
#include <QJSValue>
#include <QJsonObject>
#include <QObject>
#include <QElapsedTimer>
#include <QTimer>
#include <QVariant>

class System : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(QString reason READ reason NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(QVariantList steps READ steps NOTIFY changed)
    Q_PROPERTY(bool answering MEMBER m_answering NOTIFY changed)
    Q_PROPERTY(QString notice READ notice NOTIFY changed)
    Q_PROPERTY(bool noticeBad READ noticeBad NOTIFY changed)
    Q_PROPERTY(bool llm READ llm NOTIFY changed)
    Q_PROPERTY(int memoryTotal READ memoryTotal NOTIFY changed)
    Q_PROPERTY(int memoryUsed READ memoryUsed NOTIFY changed)
    Q_PROPERTY(QString ask MEMBER m_ask NOTIFY askChanged) // a trusted screen that Settings asked for
    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY sessionChanged)
    Q_PROPERTY(QString user MEMBER m_user NOTIFY sessionChanged)
    Q_PROPERTY(QString role MEMBER m_role NOTIFY sessionChanged)
    Q_PROPERTY(bool dark MEMBER m_dark NOTIFY prefsChanged)
    Q_PROPERTY(double scale MEMBER m_scale NOTIFY prefsChanged)
    Q_PROPERTY(QVariantList apps MEMBER m_apps CONSTANT)
public:
    explicit System(const QString &appsDir, QObject *parent = nullptr);
    QString shellSocket = "/run/vault/shell.sock", appSocket = "/run/gw/app.sock", devVapp, devUi, appsDir;

    QString state() const { return m_boot.value("state").toString(); }
    QString reason() const { return m_boot.value("reason").toString(); }
    QString version() const { return m_boot.value("version").toString(); }
    QVariantList steps() const { return m_boot.value("steps").toVariant().toList(); }
    QString notice() const { return m_boot.value("notice").toString(); }
    bool noticeBad() const { return m_boot.value("notice_bad").toBool(); }
    bool llm() const { return m_boot.value("llm").toBool(); }
    int memoryTotal() const { return m_boot.value("memory_mb").toObject().value("total").toInt(); }
    int memoryUsed() const { return memoryTotal() - m_boot.value("memory_mb").toObject().value("available").toInt(); }
    bool loggedIn() const { return !m_token.isEmpty(); }

    Q_INVOKABLE void setup(const QString &pin, const QString &user, const QString &password, QJSValue cb);
    Q_INVOKABLE void unlock(const QString &pin, bool ack, const QString &newPin, QJSValue cb);
    Q_INVOKABLE void login(const QString &user, const QString &password, QJSValue cb);
    Q_INVOKABLE void logout();
    Q_INVOKABLE void launch(const QString &app, QJSValue cb);
    Q_INVOKABLE void noticeRead() { control({ { "cmd", "notice-read" } }, [this](QJsonObject) { poll(); }); }
    Q_INVOKABLE void reboot() { control({ { "cmd", "reboot" } }, {}); }
    Q_INVOKABLE void powerOff() { control({ { "cmd", "poweroff" } }, {}); }
    Q_INVOKABLE void refreshPrefs();
    Q_INVOKABLE QString appForUser(int uid) const; // "" if this user id is not one of our apps
    void start();
    bool eventFilter(QObject *, QEvent *) override; // notices keyboard and mouse input

signals:
    void changed();
    void sessionChanged();
    void prefsChanged();
    void askChanged();
    void idle(); // nobody has touched the keyboard or mouse for LockAfterMs

private:
    void control(QJsonObject req, std::function<void(QJsonObject)> done);
    void gateway(const QByteArray &method, const QByteArray &path, const QByteArray &body,
                 std::function<void(int, QJsonObject, QByteArray cookie)> done);
    void poll();
    void forget();
    void reply(QJSValue cb, const QJsonObject &o);
    QJsonObject m_boot;
    QByteArray m_token;
    QString m_user, m_role, m_ask;
    QVariantList m_apps;
    bool m_answering = false, m_polling = false, m_active = false, m_dark = true;
    double m_scale = 1;
    QTimer m_timer, m_session, m_idle;
    QElapsedTimer m_input;
    static constexpr int LockAfterMs = 10 * 60 * 1000;
};
