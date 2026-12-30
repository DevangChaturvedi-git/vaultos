// vapp: runs one VaultOS desktop app (a QML folder) in its own window.
// It reads the login token from file descriptor 3 and talks only to the gateway.
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLibraryInfo>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QQmlAbstractUrlInterceptor>
#include <QQmlComponent>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQmlNetworkAccessManagerFactory>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <unistd.h>
#include "backend.h"

namespace {

// Refuses every network request made from QML (Image sources, XMLHttpRequest, FontLoader ...).
class DeniedReply : public QNetworkReply {
public:
    DeniedReply(QObject *parent) : QNetworkReply(parent)
    {
        setError(ContentAccessDenied, "apps have no network access");
        setOpenMode(ReadOnly);
        QMetaObject::invokeMethod(this, [this] { setFinished(true); emit finished(); }, Qt::QueuedConnection);
    }
    void abort() override {}
    qint64 readData(char *, qint64) override { return -1; }
};
class DeniedManager : public QNetworkAccessManager {
public:
    using QNetworkAccessManager::QNetworkAccessManager;
    QNetworkReply *createRequest(Operation, const QNetworkRequest &, QIODevice *) override { return new DeniedReply(this); }
};
class DeniedFactory : public QQmlNetworkAccessManagerFactory {
public:
    QNetworkAccessManager *create(QObject *parent) override { return new DeniedManager(parent); }
};

// QML may load files only from its own folder, VaultUI and Qt's modules.
class OnlyOurFiles : public QQmlAbstractUrlInterceptor {
public:
    QStringList roots;
    QUrl intercept(const QUrl &url, DataType) override
    {
        if (url.scheme() == "qrc")
            return url;
        if (url.isLocalFile()) {
            const auto clean = QDir::cleanPath(url.toLocalFile());
            const auto real = QFileInfo(clean).canonicalFilePath();
            const auto path = real.isEmpty() ? clean : real;
            for (const auto &r : roots)
                if (path == r || path.startsWith(r + '/'))
                    return url;
        }
        qWarning("refused to load %s", qPrintable(url.toString()));
        return QUrl("qrc:/refused");
    }
};

[[noreturn]] void die(const QString &m)
{
    fprintf(stderr, "vapp: %s\n", qPrintable(m));
    exit(1);
}

QByteArray readToken()
{
    QByteArray t;
    char b[256];
    ssize_t n;
    while ((n = read(3, b, sizeof b)) > 0 && t.size() < 1024)
        t.append(b, n);
    close(3);
    return t.trimmed();
}

} // namespace

int main(int argc, char **argv)
{
    qputenv("QT_QUICK_BACKEND", "software");
    QGuiApplication app(argc, argv);
    const auto args = app.arguments();
    auto opt = [&](const char *name) { const auto i = args.indexOf(name); return i > 0 ? args.value(i + 1) : QString(); };

    const auto dir = QFileInfo(opt("--app")).canonicalFilePath();
    if (dir.isEmpty())
        die("usage: vapp --app <folder>");
    auto ui = opt("--ui");
    if (ui.isEmpty())
        ui = "/usr/share/vaultos/ui";
    ui = QFileInfo(ui).canonicalFilePath();

    QFile mf(dir + "/app.json");
    if (!mf.open(QIODevice::ReadOnly))
        die("no app.json");
    const auto m = QJsonDocument::fromJson(mf.readAll()).object();
    if (m.value("id").toString() != QFileInfo(dir).fileName() || m.value("name").toString().isEmpty())
        die("bad app.json");

    Endpoint ep;
    QByteArray token;
#ifdef VAULTOS_DEV
    if (const QUrl dev(opt("--dev")); dev.isValid() && !dev.host().isEmpty()) {
        ep.host = dev.host();
        ep.port = dev.port(8443);
        ep.fingerprint = opt("--dev-fp").toLower().toLatin1();
        if (ep.fingerprint.size() != 64)
            die("--dev needs --dev-fp <sha256 of the certificate>");
    }
#endif
    if (ep.host.isEmpty()) {
        ep.socket = opt("--socket");
        if (ep.socket.isEmpty())
            ep.socket = "/run/gw/app.sock";
    }
    token = readToken();
    if (token.isEmpty())
        die("no session on file descriptor 3");

    for (const auto &f : QDir(ui + "/fonts").entryInfoList({ "*.ttf", "*.otf" }))
        QFontDatabase::addApplicationFont(f.filePath());
    app.setFont(QFont("Inter"));
    app.setApplicationName(m.value("name").toString());
    app.setDesktopFileName("vaultos." + m.value("id").toString());
    QQuickStyle::setStyle("Basic");
    for (const auto *s : { "http", "https", "file", "ftp", "mailto" }) // no app opens anything outside itself
        QDesktopServices::setUrlHandler(s, &app, "objectNameChanged");

    Backend backend(ep, token);
    QQmlEngine engine;
    DeniedFactory denied;
    engine.setNetworkAccessManagerFactory(&denied);
    OnlyOurFiles files;
    files.roots = { dir, ui, QFileInfo(QLibraryInfo::path(QLibraryInfo::QmlImportsPath)).canonicalFilePath() };
    engine.addUrlInterceptor(&files);
    engine.setImportPathList({ QLibraryInfo::path(QLibraryInfo::QmlImportsPath), ui });
    engine.setOfflineStoragePath("/nonexistent");
    QJSEngine::setObjectOwnership(&backend, QJSEngine::CppOwnership);
    engine.rootContext()->setContextProperty("Backend", &backend);
    engine.rootContext()->setContextProperty("Session", &backend.session);
    engine.rootContext()->setContextProperty("Prefs", &backend.prefs);

    QQuickWindow win;
    win.setTitle(m.value("name").toString());
    auto size = [&](const char *k, QSize d) {
        const auto a = m.value(k).toArray();
        return a.size() == 2 ? QSize(a[0].toInt(), a[1].toInt()) : d;
    };
    win.setMinimumSize(size("min_size", { 480, 320 }));
    win.resize(size("default_size", { 900, 640 }));

    // The app is created only once the login session is known, so it can rely on Session.user and .role.
    QPointer<QQuickItem> item;
    auto fit = [&] { if (item) item->setSize(win.size()); };
    QObject::connect(&win, &QWindow::widthChanged, &win, fit);
    QObject::connect(&win, &QWindow::heightChanged, &win, fit);
    QQmlComponent comp(&engine);
    QObject::connect(&backend.session, &Session::changed, &win, [&] {
        if (item)
            return;
        if (backend.session.expired || backend.session.user.isEmpty())
            die("the login session is not valid");
        comp.loadUrl(QUrl::fromLocalFile(dir + "/Main.qml"));
        item = qobject_cast<QQuickItem *>(comp.create());
        if (!item)
            die(comp.errorString().isEmpty() ? "Main.qml is not an Item" : comp.errorString());
        item->setParentItem(win.contentItem());
        fit();
        win.show();
    });
    auto paint = [&] { win.setColor(backend.prefs.dark ? QColor("#0E1116") : QColor("#F6F7F9")); };
    QObject::connect(&backend.prefs, &Prefs::changed, &win, paint);
    paint();
    // Settings may have been changed in another app: read them again when this window gets the focus.
    QObject::connect(&win, &QWindow::activeChanged, &win, [&] { if (win.isActive()) backend.loadPrefs(); });
    backend.loadPrefs();
    backend.loadSession();
    const int r = app.exec();
    delete item;
    return r;
}
