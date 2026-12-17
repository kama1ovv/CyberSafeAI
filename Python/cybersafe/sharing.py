"""Owner-controlled, temporary access to this desktop's application."""

from datetime import datetime, timedelta, timezone
from hashlib import file_digest
import hmac
import ipaddress
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Thread

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from werkzeug.wrappers import Response

from .auth import roles_required

sharing = Blueprint("sharing", __name__)
INVITE_HEADER = "X-CyberSafe-Invite"
TUNNEL_SHA256 = "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba"
TUNNEL_URL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com(?=[ /|\r\n]|$)")
VPN_RANGE = ipaddress.ip_network("100.64.0.0/10")
NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private_address(address):
    try:
        ip = ipaddress.ip_address(address)
        return ip in VPN_RANGE or any(ip in network for network in NETWORKS)
    except ValueError:
        return False


def interfaces():
    try:
        addresses = {row[4][0] for row in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        addresses = set()
    # A VPN adapter may be absent from the system hostname lookup.
    from PySide6.QtNetwork import QNetworkInterface
    addresses.update(a.toString() for a in QNetworkInterface.allAddresses())
    return sorted(a for a in addresses if private_address(a))


def _tls(address):
    """Generate a short-lived certificate. Clients pin its hash from the invitation."""
    from cheroot.ssl.builtin import BuiltinSSLAdapter
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "CyberSafe AI")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3))
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), False)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                   .sign(key, hashes.SHA256()))
    with TemporaryDirectory(prefix="cybersafe-tls-") as tmp:
        cert, secret = Path(tmp, "session.pem"), Path(tmp, "session.key")
        cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        adapter = BuiltinSSLAdapter(str(cert), str(secret))
    return adapter, certificate.fingerprint(hashes.SHA256()).hex()


class SharedEndpoint:
    """The local owner window uses a separate port and never goes through this gateway."""
    def __init__(self, app, mode, address):
        from cheroot.wsgi import Server
        self.app = app
        self.mode = mode
        self.token = secrets.token_hex(24)
        self.invite = ""
        self.error = ""
        self.resolved = mode == "lan"
        self.process = None
        self.active = True
        self.server = Server((address, 0), self.dispatch, numthreads=4, timeout=12, shutdown_timeout=2)
        self.server.max_request_body_size = app.config["MAX_CONTENT_LENGTH"]
        self.server.max_request_header_size = 32768
        if self.mode == "lan":
            self.server.ssl_adapter, pin = _tls(address)
        self.server.prepare()
        self.thread = Thread(target=self.server.serve, daemon=True, name="cybersafe-share")
        self.thread.start()
        port = self.server.bind_addr[1]
        if mode == "lan":
            self.invite = f"https://{address}:{port}/#{self.token}.{pin}"
        else:
            try:
                self._tunnel(port)
            except Exception:
                self.close()
                raise

    def dispatch(self, env, start):
        supplied = env.pop("HTTP_X_CYBERSAFE_INVITE", "")
        if not self.active or not hmac.compare_digest(supplied.encode(), self.token.encode()):
            return Response("Invitation required", 403)(env, start)
        path = env.get("PATH_INFO", "")
        if path.startswith(("/admin/connections", "/admin/data")):
            return Response("Available on the host computer only", 403)(env, start)
        env["cybersafe.remote"] = True
        env["HTTP_HOST"] = "127.0.0.1"
        env["wsgi.url_scheme"] = "https"
        if self.mode == "internet":
            # Only the local tunnel reaches this port.
            try:
                env["REMOTE_ADDR"] = str(ipaddress.ip_address(env.get("HTTP_CF_CONNECTING_IP", "")))
            except ValueError:
                pass

        def secure_response(status, headers, exc_info=None):
            output = []
            for key, value in headers:
                if key.lower() == "set-cookie" and "; secure" not in value.lower():
                    value += "; Secure"
                output.append((key, value))
            return start(status, output, exc_info)
        return self.app(env, secure_response)

    def _tunnel(self, port):
        tool = Path(os.environ["LOCALAPPDATA"], "CyberSafeAI", "cloudflared-2026.12.0.exe")
        with tool.open("rb") as handle:
            if file_digest(handle, "sha256").hexdigest() != TUNNEL_SHA256:
                raise ValueError("Неверная версия Cloudflare Tunnel.")
        # Never expose the database, mail or AI credentials to the tunnel process.
        environment = {key: os.environ[key] for key in ("SystemRoot", "USERPROFILE", "TEMP", "TMP", "LOCALAPPDATA")
                       if key in os.environ}
        self.process = subprocess.Popen(
            [str(tool), "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", env=environment,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        Thread(target=self._read_address, daemon=True, name="cybersafe-invite").start()

    def _verify_dns(self, url):
        from time import sleep
        from urllib.parse import urlsplit
        host = urlsplit(url).hostname
        for delay in (5, 10, 15, 30, 45, 60):
            sleep(delay)
            if not self.active or not self.invite:
                return
            try:
                socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            except OSError:
                continue
            self.resolved = True
            return

    def _read_address(self):
        with self.process.stdout as stream:
            for line in stream:
                match = TUNNEL_URL.search(line)
                if self.active and match and not self.invite:
                    self.invite = match.group(0) + "/#" + self.token
                    Thread(target=self._verify_dns, args=(match.group(0),), daemon=True).start()
        if self.active:
            self.invite = ""
            self.error = "Cloudflare не подключился. Остановите доступ и попробуйте снова или выберите Wi-Fi."

    def close(self):
        self.active = False
        self.invite = ""
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.server.stop()
        self.thread.join(timeout=3)


class Connections:
    def __init__(self, app):
        self.app = app
        self.lock = Lock()
        self.endpoint = None

    def open(self, mode, address):
        with self.lock:
            if self.endpoint is not None:
                raise ValueError("Сначала остановите текущий доступ.")
            if mode == "lan" and address in interfaces():
                self.endpoint = SharedEndpoint(self.app, mode, address)
            elif mode == "internet":
                self.endpoint = SharedEndpoint(self.app, mode, "127.0.0.1")
            else:
                raise ValueError("Выберите доступную сеть.")

    def close(self):
        with self.lock:
            if self.endpoint:
                self.endpoint.close()
                self.endpoint = None


@sharing.route("/admin/connections", methods=["GET", "POST"])
@roles_required("superadmin")
def manage():
    manager = current_app.extensions.get("connections")
    if not manager or request.environ.get("cybersafe.remote"):
        abort(403)
    if request.method == "POST":
        action = request.form.get("mode")
        try:
            if action == "stop":
                manager.close()
            else:
                manager.open(action, request.form.get("address"))
        except ValueError as error:
            flash(str(error), "error")
        except (OSError, RuntimeError):
            flash("Не удалось открыть доступ. Проверьте выбранную сеть и установку Cloudflare Tunnel.", "error")
        return redirect(url_for("sharing.manage"), code=303)
    return render_template("connections.html", endpoint=manager.endpoint, addresses=interfaces())
