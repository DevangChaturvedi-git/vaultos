// vshell: the VaultOS desktop shell. A Wayland compositor (on the Qt Wayland Compositor
// library) that draws the start-up, setup, PIN, login and lock screens and the desktop itself.
#include <QDir>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QLibraryInfo>
#include <QNetworkAccessManager>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQmlApplicationEngine>
#include <QQmlNetworkAccessManagerFactory>
#include <QQuickStyle>
#include "system.h"

int main(int argc, char **argv)
{
    qputenv("QT_QUICK_BACKEND", "software");
    QGuiApplication app(argc, argv);
    QString ui = "/usr/share/vaultos/ui", apps = "/usr/share/vaultos/apps", shell = ui + "/shell";
#ifdef VAULTOS_DEV
    const auto args = app.arguments();
    auto opt = [&](const char *n, const QString &d) { const auto i = args.indexOf(n); return i > 0 ? args.value(i + 1) : d; };
    ui = opt("--ui", ui);
    apps = opt("--apps", apps);
    shell = opt("--shell", shell);
#endif
    for (const auto &f : QDir(ui + "/fonts").entryInfoList({ "*.ttf", "*.otf" }))
        QFontDatabase::addApplicationFont(f.filePath());
    app.setFont(QFont("Inter"));
    app.setApplicationName("VaultOS");
    QQuickStyle::setStyle("Basic");

    System sys(apps);
#ifdef VAULTOS_DEV
    sys.shellSocket = opt("--shell-socket", sys.shellSocket);
    sys.appSocket = opt("--app-socket", sys.appSocket);
    sys.devVapp = opt("--dev-vapp", {});
    sys.devUi = ui;
#endif
    QQmlApplicationEngine engine;
    engine.setImportPathList({ QLibraryInfo::path(QLibraryInfo::QmlImportsPath), ui });
    engine.rootContext()->setContextProperty("System", &sys);
    engine.rootContext()->setContextProperty("WaylandSocket", qEnvironmentVariable("VAULTOS_WL_SOCKET", "wayland-0"));
    engine.rootContext()->setContextProperty("Prefs", &sys); // Theme reads dark and scale
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app, [] { exit(1); }, Qt::QueuedConnection);
#ifdef VAULTOS_DEV
    engine.rootContext()->setContextProperty("DevApps", true); // apps run as one user in the test build
#endif
    engine.load(QUrl::fromLocalFile(shell + "/Shell.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;
    app.installEventFilter(&sys);
    sys.start();
    return app.exec();
}
