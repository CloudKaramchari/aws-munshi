"""Email through your own SMTP server: a copy of every notification for people who are not looking at Munshi.

The settings are in ``meta/smtp``; the password is kept with the other secrets (credstore) and is never returned.
Sending is best effort: a mail problem never stops an audit. The last problem is shown on the Settings page.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
import smtplib
import socket
import ssl
import threading
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from typing import Iterable, List, Optional, Tuple

from . import credstore
from . import db as dbmod

log = logging.getLogger(__name__)

META_ID = SECRET_ID = "smtp"
SECURITY = ("starttls", "ssl", "none")
EMAIL = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")
NOT_REAL = {"demo@munshi.dev"}  # the demo login: nobody here reads that mailbox
TIMEOUT = 10


class MailError(ValueError):
    pass


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _address(host: str, port: int) -> str:
    """Resolve once and connect to exactly what was checked, and never a cloud metadata address."""
    try:
        ips = [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (socket.gaierror, UnicodeError):
        raise MailError(f"The server name {host} was not found")
    for raw in ips:
        ip = ipaddress.ip_address(raw.split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip) == "fd00:ec2::254":
            raise MailError("This server address is not allowed")
    return sorted(ips, key=lambda i: ":" in i)[0]  # IPv4 first: many networks have no IPv6 route


# --------------------------------------------------------------------- settings
def get(db) -> dict:
    doc = db[dbmod.META].find_one({"_id": META_ID}) or {}
    keys = ("host", "port", "security", "username", "from_email", "from_name", "extra_to", "enabled", "has_password",
            "updated_at", "updated_by", "last_sent_at", "last_error", "last_error_at")
    return {k: doc.get(k) for k in keys}


def _clean(db, body: dict) -> Tuple[dict, Optional[str]]:
    """(settings, password to use). Raises MailError on bad input."""
    old = db[dbmod.META].find_one({"_id": META_ID}) or {}

    def text(key: str, limit: int = 254) -> str:
        value = (body.get(key) or "").strip()
        if len(value) > limit or re.search(r"[\x00-\x1f\x7f]", value):
            raise MailError(f"{key.replace('_', ' ').capitalize()} is not valid")
        return value

    host, port, security = text("host").lower(), body.get("port"), body.get("security")
    if not re.fullmatch(r"[a-z0-9.:_-]+", host):
        raise MailError("Enter the server name, for example smtp.gmail.com")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise MailError("The port is usually 587 or 465")
    if security not in SECURITY:
        raise MailError("Choose the encryption")
    sender = text("from_email")
    if not EMAIL.fullmatch(sender):
        raise MailError("Enter a valid sender address")
    extra = [e.strip().lower() for e in body.get("extra_to") or [] if e.strip()]
    if len(extra) > 10 or any(not EMAIL.fullmatch(e) for e in extra):
        raise MailError("'Also send to' takes up to 10 valid email addresses")
    app_url = text("app_url")
    if app_url and not re.fullmatch(r"https?://[^\s/]+", app_url):
        raise MailError("The dashboard address is not valid")
    username, password = text("username"), body.get("password") or None
    if username and security == "none":
        raise MailError("Without encryption the password would be readable on the network. Choose STARTTLS or SSL/TLS, or remove the username")
    if username and not password:
        if not old.get("has_password"):
            raise MailError("Enter the password")
        if (old.get("host"), old.get("port"), old.get("security"), old.get("username")) != (host, port, security, username):
            raise MailError("Enter the password again: the server or username has changed")
        password = (credstore.get(SECRET_ID) or {}).get("password")
    return {"host": host, "port": port, "security": security, "username": username or None, "from_email": sender,
            "from_name": text("from_name", 100) or "Munshi", "extra_to": extra, "app_url": app_url or None,
            "enabled": bool(body.get("enabled", True)), "has_password": bool(username)}, password if username else None


def save(db, body: dict, user: str) -> dict:
    doc, password = _clean(db, body)
    _address(doc["host"], doc["port"])
    if body.get("password") and password:
        try:
            credstore.put(SECRET_ID, {"password": password})
        except credstore.CredentialStoreError as exc:
            raise MailError(f"The password was not saved. {exc}") from exc
    db[dbmod.META].update_one({"_id": META_ID}, {"$set": {**doc, "updated_at": utcnow(), "updated_by": user, "last_error": None,
                                                         "last_error_at": None}}, upsert=True)
    return get(db)


# ---------------------------------------------------------------------- sending
def _connect(cfg: dict) -> smtplib.SMTP:
    ip = _address(cfg["host"], cfg["port"])
    context = ssl.create_default_context()

    class Plain(smtplib.SMTP):
        def _get_socket(self, host, port, timeout):
            return socket.create_connection((ip, port), timeout)

    class Tls(smtplib.SMTP_SSL):
        def _get_socket(self, host, port, timeout):
            return context.wrap_socket(socket.create_connection((ip, port), timeout), server_hostname=cfg["host"])

    if cfg["security"] == "ssl":
        return Tls(cfg["host"], cfg["port"], timeout=TIMEOUT, context=context)
    server = Plain(cfg["host"], cfg["port"], timeout=TIMEOUT)
    if cfg["security"] == "starttls":
        try:
            server.starttls(context=context)
        except BaseException:
            server.close()
            raise
    return server


def _send(cfg: dict, password: Optional[str], to: Iterable[str], subject: str, text: str) -> None:
    """One message per person, so recipients do not see each other."""
    with _connect(cfg) as server:
        if cfg.get("username"):
            server.login(cfg["username"], password or "")
        for address in to:
            msg = EmailMessage()
            msg["Subject"] = re.sub(r"[\x00-\x1f\x7f]+", " ", subject)[:200]
            msg["From"] = formataddr((cfg.get("from_name") or "Munshi", cfg["from_email"]))
            msg["To"] = address
            msg["Date"] = formatdate()
            msg["Message-ID"] = make_msgid(domain=cfg["from_email"].split("@")[1])
            msg["Auto-Submitted"] = "auto-generated"
            msg.set_content(text)
            server.send_message(msg)


def explain(exc: Exception, password: Optional[str] = None) -> str:
    if isinstance(exc, MailError):
        return str(exc)
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "The server rejected the username or password. Gmail and Microsoft 365 accounts with two-step sign-in need an app password."
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return "The server does not support this encryption or sign-in. Try another port or encryption."
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "The server's certificate is not valid for this name, so the connection was refused."
    if isinstance(exc, ssl.SSLError):
        return "Encryption failed. Port 465 normally uses SSL/TLS and port 587 uses STARTTLS."
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "The server refused the recipient address."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return "The server does not allow this sender address."
    if isinstance(exc, (smtplib.SMTPServerDisconnected, OSError)) and not isinstance(exc, smtplib.SMTPResponseException):
        return "No answer from the server. Check its name, port and encryption, and that the network allows it."
    text = f"{type(exc).__name__}: {exc}"
    return (text.replace(password, "[hidden]") if password else text)[:300]


def test(db, body: dict, to: str) -> dict:
    """Send a test message with the values on the form, saved or not."""
    to = (to or "").strip().lower()
    if not EMAIL.fullmatch(to):
        raise MailError("Enter a valid address to send the test to")
    if to in NOT_REAL:
        raise MailError("That is the demo login, not a real mailbox. Enter your own address")
    cfg, password = _clean(db, body)
    try:
        _send(cfg, password, [to], "Munshi test email", "Email from Munshi works. IAM audit notifications will arrive like this.\n")
    except Exception as exc:
        raise MailError(explain(exc, password)) from None
    return {"sent_to": to}


def _deliver(db, to: List[str], subject: str, text: str, link: Optional[str]) -> None:
    cfg = db[dbmod.META].find_one({"_id": META_ID}) or {}
    if not cfg.get("enabled"):
        return
    people = sorted({e.lower() for e in [*to, *(cfg.get("extra_to") or [])] if e and EMAIL.fullmatch(e)} - NOT_REAL)
    if not people:
        return
    if link and cfg.get("app_url"):
        text += f"\n\nOpen in Munshi: {cfg['app_url']}{link}"
    password = None
    try:
        if cfg.get("username"):
            password = (credstore.get(SECRET_ID) or {}).get("password")
        _send(cfg, password, people, subject, text + "\n")
        result = {"last_sent_at": utcnow(), "last_error": None, "last_error_at": None}
    except Exception as exc:
        log.warning("notification email failed: %s", type(exc).__name__)
        result = {"last_error": explain(exc, password), "last_error_at": utcnow()}
    db[dbmod.META].update_one({"_id": META_ID}, {"$set": result})


def _deliver_safely(*args) -> None:
    try:
        _deliver(*args)
    except Exception:
        log.exception("notification email failed")


def notify(db, to: List[str], subject: str, text: str, link: Optional[str] = None) -> None:
    """Email a notification without holding up the caller."""
    threading.Thread(target=_deliver_safely, args=(db, to, subject, text, link), daemon=True).start()
