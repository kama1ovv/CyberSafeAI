"""Native shell for a local or hosted CyberSafe AI application."""

import ctypes
import hashlib
import os
import secrets
import sys
from pathlib import Path
from threading import Thread

from dotenv import load_dotenv
from PySide6.QtCore import QCoreApplication, QEvent, QLockFile, QSettings, QStandardPaths, Qt, QUrl, Signal
from PySide6.QtGui import QColor, QIcon, QKeySequence, QShortcut
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineSettings,
    QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox
from waitress import create_server, wasyncore
from werkzeug.exceptions import SecurityError

from .device import DEVICE_HEADER, DEVICE_SECRET_PATTERN


PROJECT_ROOT = Path(__file__).resolve().parent.parent
BRAND_ASSETS = Path(__file__).resolve().parent / "static"
WINDOW_COLORS = {"light": ("#f2f2f4", "#18181b"), "dark": ("#141416", "#f4f4f5")}
DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_BORDER_COLOR = 34
DWMWA_CAPTION_COLOR = 35
DWMWA_TEXT_COLOR = 36


def colorref(color):
    return color.red() | (color.green() << 8) | (color.blue() << 16)


def _device_secret(scope_id):
    import keyring

    service = "CyberSafeAI.Device"
    try:
        stored = keyring.get_password(service, scope_id)
        if stored and DEVICE_SECRET_PATTERN.fullmatch(stored):
            return stored
        secret = secrets.token_urlsafe(32)
        keyring.set_password(service, scope_id, secret)
        return secret
    except keyring.errors.KeyringError:
        print("CyberSafe AI: хранилище ключей устройства недоступно.", file=sys.stderr)
        return None


def desktop_profile(scope, parent, certificate=None):
    name = hashlib.sha256(scope.encode()).hexdigest()[:24]
    data = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation))
    storage = data / "WebEngine" / name
    storage.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(storage / "cybersafe.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        raise ValueError("Не удалось открыть данные устройства. Проверьте, не запущен ли уже CyberSafe AI.")
    if certificate:
        from PySide6.QtWebEngineCore import QWebEngineProfileBuilder
        builder = QWebEngineProfileBuilder()
        builder.setAdditionalTrustedCertificates([certificate])
        builder.setPersistentCookiesPolicy(QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)
        builder.setPersistentStoragePath(str(storage / "client"))
        profile = builder.createProfile(name, parent)
    else:
        profile = QWebEngineProfile(parent)
    profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
    return profile, lock, _device_secret(name)


def server_url(value):
    url = QUrl(value, QUrl.ParsingMode.StrictMode)
    if (
        not url.isValid()
        or url.scheme() != "https"
        or not url.host()
        or "@" in url.authority()
        or url.path() not in {"", "/"}
        or url.hasQuery()
        or url.hasFragment()
    ):
        raise ValueError(
            "В CYBERSAFE_SERVER_URL укажите HTTPS-адрес сервера без пути, например "
            "https://cybersafe.example.org."
        )
    url.setPath("/")
    return url


def origin(url):
    scheme = url.scheme()
    return scheme, url.host(), url.port(443 if scheme == "https" else 80)


class LocalServer:
    def __init__(self, app):
        self.socket_map = {}
        self.server = create_server(
            app,
            map=self.socket_map,
            host="127.0.0.1",
            port=0,
            threads=4,
            expose_tracebacks=False,
            max_request_body_size=app.config.get("MAX_CONTENT_LENGTH") or 8 * 1024 * 1024,
        )
        self.url = QUrl(f"http://127.0.0.1:{self.server.effective_port}/")
        self.thread = Thread(target=self.server.run, name="cybersafe-http", daemon=True)
        self.thread.start()

    def close(self):
        self.server.task_dispatcher.shutdown(timeout=2)
        if self.thread.is_alive():
            # Close sockets in the same thread that owns Waitress's event loop.
            self.server.trigger.pull_trigger(
                lambda: wasyncore.close_all(self.socket_map)
            )
            self.thread.join(timeout=2)
        else:
            wasyncore.close_all(self.socket_map)


class AppRequests(QWebEngineUrlRequestInterceptor):
    def __init__(self, base_url, parent, device_secret, invitation=None):
        super().__init__(parent)
        self.invitation = invitation
        self.allowed_origin = origin(base_url)
        self.device_secret = device_secret.encode("ascii") if device_secret else None

    def interceptRequest(self, request):
        url = request.requestUrl()
        if url.scheme() == "data":
            return
        if origin(url) != self.allowed_origin:
            request.block(True)
        else:
            if self.device_secret:
                request.setHttpHeader(DEVICE_HEADER.encode("ascii"), self.device_secret)
            if self.invitation:
                from .sharing import INVITE_HEADER
                request.setHttpHeader(INVITE_HEADER.encode("ascii"), self.invitation.encode("ascii"))


class AppPage(QWebEnginePage):
    theme_changed = Signal(str)
    theme_preference = Signal(str)

    def __init__(self, profile, base_url, parent):
        super().__init__(profile, parent)
        self.allowed_origin = origin(base_url)
        # A scanner submission redirects, so the initiating click belongs to the previous page.
        self.settings().setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, False)

    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        return origin(url) == self.allowed_origin

    def javaScriptConsoleMessage(self, level, message, line_number, source_id):
        preference = message.removeprefix("CyberSafeAI:preference:")
        if preference != message and preference in ("light", "dark", "system"):
            self.theme_preference.emit(preference)
            return
        prefix = "CyberSafeAI:theme:"
        if message.startswith(prefix) and message[len(prefix):] in WINDOW_COLORS:
            self.theme_changed.emit(message[len(prefix):])
            return
        super().javaScriptConsoleMessage(level, message, line_number, source_id)


class DesktopWindow(QMainWindow):
    def __init__(self, base_url, profile, device_secret=None, invitation=None):
        super().__init__()
        self.base_url = base_url
        self.setWindowTitle("CyberSafe AI")
        self.setWindowIcon(QIcon(str(BRAND_ASSETS / "cybersafe.ico")))
        self.resize(1200, 800)
        self.setMinimumSize(620, 480)

        self.web = QWebEngineView(self)
        self.interceptor = AppRequests(base_url, profile, device_secret, invitation)
        profile.setUrlRequestInterceptor(self.interceptor)
        profile.downloadRequested.connect(self.save_download)
        self.page = AppPage(profile, base_url, self.web)
        self.support_view = None
        self.page.newWindowRequested.connect(self.open_support)
        self.web.urlChanged.connect(self.close_support_on_auth)
        self.web.setPage(self.page)
        self.page.theme_changed.connect(self.apply_theme)
        settings = self.web.settings()
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, False
        )
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False
        )
        self.web.loadFinished.connect(self.show_load_status)
        self.setCentralWidget(self.web)
        initial_theme = "dark" if QApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark else "light"
        self.apply_theme(initial_theme)

        for action, shortcut in (
            (QWebEnginePage.WebAction.Back, QKeySequence.StandardKey.Back),
            (QWebEnginePage.WebAction.Forward, QKeySequence.StandardKey.Forward),
            (QWebEnginePage.WebAction.Reload, QKeySequence.StandardKey.Refresh),
        ):
            button = self.page.action(action)
            button.setShortcut(shortcut)
            self.addAction(button)
        QShortcut(QKeySequence("F1"), self, self.show_about)

    def navigate(self, path):
        self.web.setUrl(self.base_url.resolved(QUrl(path)))

    def open_support(self, request):
        url = request.requestedUrl()
        if not request.isUserInitiated() or origin(url) != origin(self.base_url) or url.path() != "/chat":
            return
        if self.support_view is None:
            view = QWebEngineView(self)
            view.setWindowFlag(Qt.WindowType.Window, True)
            view.setWindowTitle("Поддержка · CyberSafe AI")
            view.setMinimumSize(480, 460)
            view.resize(800, 720)
            page = AppPage(self.page.profile(), self.base_url, view)
            view.setPage(page)
            view.settings().setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, False)
            view.settings().setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False)
            view.urlChanged.connect(self.close_support_on_auth)
            self.support_view = view
        if not self.support_view.isVisible():
            request.openIn(self.support_view.page())
        self.support_view.showNormal()
        self.support_view.raise_()
        self.support_view.activateWindow()

    def close_support_on_auth(self, url):
        if self.support_view and url.path().startswith(("/login", "/logout", "/switch-profile", "/start", "/register", "/recover")):
            self.support_view.close()
            self.support_view.deleteLater()
            self.support_view = None

    def closeEvent(self, event):
        if self.support_view:
            self.support_view.close()
        super().closeEvent(event)

    def show_load_status(self, ok):
        self.web.setToolTip("" if ok else "Страница недоступна. Нажмите F5, чтобы повторить.")

    def apply_theme(self, theme):
        background, foreground = (QColor(value) for value in WINDOW_COLORS[theme])
        self.page.setBackgroundColor(background)
        if sys.platform != "win32":
            return
        window = ctypes.c_void_p(int(self.winId()))
        for attribute, value in (
            (DWMWA_USE_IMMERSIVE_DARK_MODE, int(theme == "dark")),
            (DWMWA_BORDER_COLOR, colorref(background)),
            (DWMWA_CAPTION_COLOR, colorref(background)),
            (DWMWA_TEXT_COLOR, colorref(foreground)),
        ):
            data = ctypes.c_uint32(value)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(window, attribute, ctypes.byref(data), ctypes.sizeof(data))

    def show_about(self):
        QMessageBox.about(
            self,
            "О CyberSafe AI",
            "CyberSafe AI помогает оценивать подозрительные материалы "
            "и управлять личным планом цифровой безопасности.",
        )

    def save_download(self, request):
        directory = QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.DownloadLocation
        )
        filename = Path(request.suggestedFileName()).name or "cybersafe-export"
        destination, _ = QFileDialog.getSaveFileName(
            self, "Сохранить файл", str(Path(directory) / filename)
        )
        if not destination:
            request.cancel()
            return
        target = Path(destination)
        request.setDownloadDirectory(str(target.parent))
        request.setDownloadFileName(target.name)
        request.accept()


def run_desktop(*, demo_dir=None, packaged=False, personal=False, on_ready=None):
    if not demo_dir and not packaged and not personal:
        load_dotenv(PROJECT_ROOT / ".env")
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CyberSafeAI.Desktop")
    application = QApplication([sys.argv[0]])
    application.setApplicationName("CyberSafe AI")
    application.setWindowIcon(QIcon(str(BRAND_ASSETS / "cybersafe.ico")))
    invitation = certificate = host_manager = None
    temporary = None
    if packaged:
        from .windows import configure
        choice = configure(application, choose="--connect" in sys.argv, demo="--demo" in sys.argv,
                           personal="--personal" in sys.argv)
        if not choice:
            return 0
        if choice == "personal":
            personal = True
        elif isinstance(choice, tuple):
            invitation, certificate = choice
        elif choice is not True:
            temporary, demo_dir = choice, choice.name
    personal_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "CyberSafeAI" / "personal"
    configured_url = "" if personal else os.environ.get("CYBERSAFE_SERVER_URL", "").strip()
    local = None
    snapshot = None
    from .startup import LoadingWindow
    # Only a theme hint is cached. User preferences still come from the signed-in profile.
    target = str(personal_dir) if personal else configured_url or str(Path(os.getenv("CYBERSAFE_INSTANCE_DIR") or PROJECT_ROOT / "instance").resolve())
    theme_key = "startup/" + hashlib.sha256(target.encode()).hexdigest()[:24]
    settings = QSettings("CyberSafeAI", "Desktop")
    theme = "system" if demo_dir else settings.value(theme_key, "system")
    loading = LoadingWindow(theme)
    profile = lock = window = None
    try:
        if demo_dir:
            from demo_database import demo_app
            device_secret = secrets.token_urlsafe(32)
            loading.status.setText("Подготавливаем учебные примеры…")
            app = loading.prepare(lambda: demo_app(demo_dir, device_secret))
            if app is None:
                return 0
            local = LocalServer(app)
            base_url = local.url
            profile = QWebEngineProfile(application)
        elif configured_url:
            base_url = server_url(configured_url)
            loading.show()
            scope = f"server:{origin(base_url)}"
        else:
            from cybersafe import create_app

            if personal:
                from .demo_mail import personal_app
                app = loading.prepare(lambda: personal_app(personal_dir))
            else:
                app = loading.prepare(lambda: create_app({"TRUSTED_HOSTS": ["127.0.0.1"], "DESKTOP_HOST": True}))
            if app is None:
                return 0
            # Invalid Host headers leave Flask without a URL adapter for the
            # normal error page and its url_for calls.
            app.register_error_handler(SecurityError, lambda error: error.get_response())
            local = LocalServer(app)
            base_url = local.url
            scope = "local:" + os.path.normcase(app.instance_path)
            host_manager = app.extensions.get("connections")
            snapshot = app.extensions.get("local_snapshot")

        if not demo_dir:
            profile, lock, device_secret = desktop_profile(scope, application, certificate)
        window = DesktopWindow(base_url, profile, device_secret, invitation)
        if demo_dir:
            window.setWindowTitle("CyberSafe AI · Учебная база")
        else:
            def remember_theme(preference):
                if settings.value(theme_key, "system") != preference:
                    settings.setValue(theme_key, preference)
            window.page.theme_preference.connect(remember_theme)
        loading.status.setText("Открываем рабочее пространство…")
        def reveal(ok):
            window.web.loadFinished.disconnect(reveal)
            if invitation and not ok:
                loading.hide()
                QMessageBox.warning(window, "Подключение", "Не удалось открыть сервер. Проверьте, что основной ПК доступен, и запросите актуальное приглашение.")
                application.quit()
                return
            if on_ready:
                on_ready(window, ok)
            else:
                window.show()
            loading.hide()
            if snapshot:
                snapshot.start()
        window.web.loadFinished.connect(reveal)
        window.navigate("/start?initial=1")
        return application.exec()
    except ValueError as error:
        if on_ready:
            raise
        QMessageBox.critical(None, "CyberSafe AI", str(error))
        return 1
    except Exception as error:
        if on_ready:
            raise
        print(f"CyberSafe AI: {type(error).__name__}", file=sys.stderr)
        QMessageBox.critical(
            None,
            "CyberSafe AI",
            "Не удалось запустить приложение. Проверьте подключение к серверу и настройку базы данных.",
        )
        return 1
    finally:
        loading.close()
        # QWebEngine pages must be destroyed before their profile.
        for widget in (window, profile):
            if widget is not None:
                widget.deleteLater()
                QCoreApplication.sendPostedEvents(widget, QEvent.Type.DeferredDelete)
        if lock is not None:
            lock.unlock()
        if host_manager:
            host_manager.close()
        if local is not None:
            local.close()
            if demo_dir:
                from .models import db
                with app.app_context():
                    db.engine.dispose()
        if snapshot:
            snapshot.stop()
        if temporary:
            temporary.cleanup()
