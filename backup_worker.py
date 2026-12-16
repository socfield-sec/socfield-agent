#!/usr/bin/env python3
"""
SocField Zero-Knowledge Multi-Channel Backup worker (Prompt 53, ARCHITECTURE.md section 53).

One file for Linux and Windows, Python 3 standard library only. It ships next to the agent (like vuln_scanner.py and
malware_scanner.py) and serves two roles:

  * the agents load it as a module and embed BackupManager: it keeps the hub's backup policy in memory (channel credentials
    are never written to disk by the agent), runs the schedule, spawns this file as a separate low-impact process for each
    run and reports results in the next ingest batch ("backup_report", "backup_status", command results);
  * as a program it is the worker itself (run-job / test-job, fed a JSON job on stdin) and the customer's local tool:
        backup_worker.py keygen  [--key-file PATH] [--force]     create the customer-held AES-256 key (once, as root / Administrator)
        backup_worker.py key-id  [--key-file PATH]               print the key fingerprint shown in /console
        backup_worker.py decrypt OUT PART [PART ...] [--key-file PATH]   join the .partNNN files and decrypt them

Zero knowledge: every database dump and file archive is compressed and encrypted while it is produced (mysqldump / pg_dump /
tar stream -> gzip -> AES-256-GCM), so no plaintext backup ever touches the disk and the hub never sees the key, the database
credentials or the data. The key lives only on this server (SF_BACKUP_KEY_FILE, default /etc/socfield/backup.key or
%ProgramData%\\SocField\\backup.key); database credentials come from a local file (SF_BACKUP_DB_CNF / SF_BACKUP_PGPASS).
Lose the key and the backups cannot be restored by anyone, SocField included.

File format SFBK v1 (STREAM construction, every chunk authenticated, truncation and reordering detected):
    header  = "SFBK" 0x01 | key_id (8) | salt (16) | chunk_size (uint32 BE)                      33 bytes, AAD of every chunk
    file key = HKDF-SHA256(customer key, salt, "socfield-backup-v1 file key")
    chunk i = AES-256-GCM(file key, nonce = 0x00*7 | uint32 BE i | final flag, plaintext[i]) || tag (16)
The ciphertext is cut into 45 MiB parts (<name>.sfbk.part001, ...) exactly like `split -b 45M`, so `cat` joins them; each
part goes to its Telegram forum topic (under the 50 MB Bot API limit) and / or to the customer's own Cloudflare R2 / S3 bucket.
"""

from __future__ import print_function

import calendar
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import struct
import subprocess
import sys
import threading
import time

WORKER_VERSION = "1.0.0"
MAGIC = b"SFBK\x01"
HEADER_SIZE = 33
CHUNK_SIZE = 1024 * 1024
TAG_SIZE = 16
PART_SIZE = 45 * 1024 * 1024
KINDS = ("database", "web", "config", "logs")
KIND_LABEL = {"database": "DATABASE", "web": "WEB CODE", "config": "SERVER CONFIGS", "logs": "AUDIT LOGS"}
INTERVALS = (6, 12, 24, 48, 168)
WINDOWS = os.name == "nt"
NO_WINDOW = 0x08000000 if WINDOWS else 0
BELOW_NORMAL = 0x00004000 if WINDOWS else 0
SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "__pycache__"}
MYSQL_SKIP = {"information_schema", "performance_schema", "sys", "mysql"}
TELEGRAM_HOST = "api.telegram.org"
RUN_FOLDER = re.compile(r"^(\d{8}T\d{6}Z)-[a-f0-9]{8,32}$")
DEFAULT_SCHEDULE = {"interval_hours": 24, "hour_utc": 2}


class BackupError(Exception):
    pass


def _log(message):
    sys.stderr.write("%s socfield-backup: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message))
    sys.stderr.flush()


def default_paths():
    """Local-only locations: the key and the database credential files never leave this server."""
    if WINDOWS:
        base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "SocField")
        return {"key": os.path.join(base, "backup.key"), "db_cnf": os.path.join(base, "backup-db.cnf"),
                "pgpass": os.path.join(base, "backup-pgpass.conf")}
    return {"key": "/etc/socfield/backup.key", "db_cnf": "/etc/socfield/backup-db.cnf", "pgpass": "/etc/socfield/backup-pgpass"}


# --------------------------------------------------------------------------------------------
# AES-256-GCM: the `cryptography` package when present, otherwise OpenSSL's libcrypto through ctypes (the same library
# Python's own ssl module uses, so it exists wherever HTTPS works).
# --------------------------------------------------------------------------------------------
_BACKEND = None


def _libcrypto():
    import ctypes
    import ctypes.util
    names = []
    if WINDOWS:
        import glob
        for base in {sys.base_prefix, sys.prefix, os.path.dirname(sys.executable)}:
            names += sorted(glob.glob(os.path.join(base, "DLLs", "libcrypto*.dll")), reverse=True)
            names += sorted(glob.glob(os.path.join(base, "libcrypto*.dll")), reverse=True)
        names += ["libcrypto-3-x64.dll", "libcrypto-3.dll", "libcrypto-1_1-x64.dll", "libcrypto-1_1.dll"]
    else:
        found = None
        try:
            found = ctypes.util.find_library("crypto")
        except Exception:
            found = None
        names += ([found] if found else []) + ["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", "libcrypto.dylib"]
    for name in names:
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_aes_256_gcm  # noqa: B018 - raises AttributeError on a library without GCM
        except (OSError, AttributeError):
            continue
        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_CIPHER_CTX_free.restype = None
        return lib
    raise BackupError("no AES-GCM implementation: install python3-cryptography (pip install cryptography) or OpenSSL")


class _LibCryptoGcm(object):
    def __init__(self, key):
        import ctypes
        self.ct = ctypes
        self.lib = _libcrypto()
        self.key = bytes(key)

    def _run(self, encrypt, nonce, data, aad, tag=None):
        ct, lib = self.ct, self.lib
        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise BackupError("libcrypto: cannot allocate a cipher context")
        handle = ct.c_void_p(ctx)
        try:
            init = lib.EVP_EncryptInit_ex if encrypt else lib.EVP_DecryptInit_ex
            update = lib.EVP_EncryptUpdate if encrypt else lib.EVP_DecryptUpdate
            final = lib.EVP_EncryptFinal_ex if encrypt else lib.EVP_DecryptFinal_ex
            if init(handle, ct.c_void_p(lib.EVP_aes_256_gcm()), None, None, None) != 1:
                raise BackupError("libcrypto: init failed")
            if lib.EVP_CIPHER_CTX_ctrl(handle, 0x9, len(nonce), None) != 1:   # EVP_CTRL_GCM_SET_IVLEN
                raise BackupError("libcrypto: iv length rejected")
            if init(handle, None, None, self.key, bytes(nonce)) != 1:
                raise BackupError("libcrypto: key setup failed")
            outl = ct.c_int(0)
            if aad and update(handle, None, ct.byref(outl), bytes(aad), len(aad)) != 1:
                raise BackupError("libcrypto: aad rejected")
            out = ct.create_string_buffer(len(data) + 32)
            if data and update(handle, out, ct.byref(outl), bytes(data), len(data)) != 1:
                raise BackupError("libcrypto: update failed")
            written = outl.value if data else 0
            if not encrypt:
                tag_buf = ct.create_string_buffer(bytes(tag), TAG_SIZE)
                if lib.EVP_CIPHER_CTX_ctrl(handle, 0x11, TAG_SIZE, tag_buf) != 1:   # EVP_CTRL_GCM_SET_TAG
                    raise BackupError("libcrypto: tag rejected")
            tail = ct.c_int(0)
            if final(handle, ct.byref(out, written), ct.byref(tail)) != 1:
                if encrypt:
                    raise BackupError("libcrypto: finalisation failed")
                raise BackupError("authentication failed: wrong key, or the file is damaged or incomplete")
            written += tail.value
            if not encrypt:
                return out.raw[:written]
            tag_out = ct.create_string_buffer(TAG_SIZE)
            if lib.EVP_CIPHER_CTX_ctrl(handle, 0x10, TAG_SIZE, tag_out) != 1:   # EVP_CTRL_GCM_GET_TAG
                raise BackupError("libcrypto: cannot read the tag")
            return out.raw[:written] + tag_out.raw
        finally:
            lib.EVP_CIPHER_CTX_free(handle)

    def encrypt(self, nonce, data, aad):
        return self._run(True, nonce, data, aad)

    def decrypt(self, nonce, data, aad):
        if len(data) < TAG_SIZE:
            raise BackupError("authentication failed: the file is incomplete")
        return self._run(False, nonce, data[:-TAG_SIZE], aad, data[-TAG_SIZE:])


class _PyCaGcm(object):
    def __init__(self, key):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.aead = AESGCM(bytes(key))

    def encrypt(self, nonce, data, aad):
        return self.aead.encrypt(bytes(nonce), bytes(data), bytes(aad))

    def decrypt(self, nonce, data, aad):
        try:
            return self.aead.decrypt(bytes(nonce), bytes(data), bytes(aad))
        except Exception:
            raise BackupError("authentication failed: wrong key, or the file is damaged or incomplete")


def crypto_backend():
    """'cryptography', 'libcrypto' or '' (no AES-GCM available)."""
    global _BACKEND
    if _BACKEND is None:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
            _BACKEND = "cryptography"
        except Exception:
            try:
                _libcrypto()
                _BACKEND = "libcrypto"
            except BackupError:
                _BACKEND = ""
    return _BACKEND


def gcm(key):
    backend = crypto_backend()
    if backend == "cryptography":
        return _PyCaGcm(key)
    if backend == "libcrypto":
        return _LibCryptoGcm(key)
    raise BackupError("no AES-GCM implementation: install python3-cryptography (pip install cryptography)")


def hkdf(key, salt, info, length=32):
    prk = hmac.new(salt, key, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + struct.pack("B", counter), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# --------------------------------------------------------------------------------------------
# the customer-held key
# --------------------------------------------------------------------------------------------
def key_id(key):
    return hashlib.sha256(b"socfield-backup-key-id-v1" + key).digest()[:8]


def format_key_id(raw):
    text = raw.hex()
    return "-".join(text[i:i + 4] for i in range(0, 16, 4))


def load_key(path):
    try:
        with open(path, "r", encoding="ascii") as handle:
            lines = [line.strip() for line in handle.read(4096).splitlines()]
    except (OSError, UnicodeDecodeError):
        raise BackupError("backup key not found at %s (create it once with: backup_worker.py keygen)" % path)
    for line in lines:
        if line and not line.startswith("#"):
            if re.match(r"^[0-9a-fA-F]{64}$", line):
                return bytes.fromhex(line)
            break
    raise BackupError("backup key file %s is not a 64-hex-character key" % path)


def keygen(path, force=False):
    if os.path.exists(path) and not force:
        raise BackupError("%s already exists; it protects your existing backups. Use --force only if you really want a new key." % path)
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        os.makedirs(parent, 0o700)
    key = os.urandom(32)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write("# SocField backup key (AES-256). Keep an offline copy: without it no backup can be restored.\n")
        handle.write("# Fingerprint %s\n%s\n" % (format_key_id(key_id(key)), key.hex()))
    os.replace(tmp, path)
    if WINDOWS:
        subprocess.call(["icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
    return key


# --------------------------------------------------------------------------------------------
# streaming encryption into 45 MiB parts
# --------------------------------------------------------------------------------------------
def _nonce(counter, final):
    return b"\x00" * 7 + struct.pack(">I", counter) + (b"\x01" if final else b"\x00")


class SealedWriter(object):
    """File-like sink: plaintext in, SFBK v1 ciphertext out, cut into PART_SIZE files while it is written. on_part(path, n)
    is called for each finished part (the caller uploads and deletes it), so at most one part is ever on disk."""

    def __init__(self, key, out_dir, file_name, on_part, part_size=PART_SIZE):
        salt = os.urandom(16)
        self.header = MAGIC + key_id(key) + salt + struct.pack(">I", CHUNK_SIZE)
        self.aead = gcm(hkdf(key, salt, b"socfield-backup-v1 file key"))
        self.out_dir = out_dir
        self.file_name = file_name
        self.on_part = on_part
        self.part_size = part_size
        self.buffer = bytearray()
        self.counter = 0
        self.digest = hashlib.sha256()
        self.size = 0
        self.parts = 0
        self.handle = None
        self.fill = 0
        self.closed = False
        self._emit(self.header)

    def writable(self):
        return True

    def write(self, data):
        self.buffer.extend(data)
        while len(self.buffer) > CHUNK_SIZE:
            chunk = bytes(self.buffer[:CHUNK_SIZE])
            del self.buffer[:CHUNK_SIZE]
            self._emit(self.aead.encrypt(_nonce(self.counter, False), chunk, self.header))
            self.counter += 1
        return len(data)

    def flush(self):
        pass

    def close(self):
        if self.closed:
            return
        self.closed = True
        self._emit(self.aead.encrypt(_nonce(self.counter, True), bytes(self.buffer), self.header))
        self.buffer = bytearray()
        self._finish_part()

    def abort(self):
        self.closed = True
        if self.handle is not None:
            path = self.handle.name
            self.handle.close()
            self.handle = None
            _unlink(path)

    def _emit(self, data):
        self.digest.update(data)
        self.size += len(data)
        view = memoryview(data)
        while len(view):
            if self.handle is None:
                self.parts += 1
                self.handle = open(os.path.join(self.out_dir, "%s.part%03d" % (self.file_name, self.parts)), "wb")
                self.fill = 0
            room = self.part_size - self.fill
            piece = view[:room]
            self.handle.write(piece)
            self.fill += len(piece)
            view = view[len(piece):]
            if self.fill >= self.part_size:
                self._finish_part()

    def _finish_part(self):
        if self.handle is None:
            return
        path = self.handle.name
        self.handle.close()
        self.handle = None
        self.on_part(path, self.parts)


class _JoinedReader(object):
    def __init__(self, paths):
        self.paths = list(paths)
        self.handle = None

    def read(self, size):
        out = bytearray()
        while len(out) < size:
            if self.handle is None:
                if not self.paths:
                    break
                self.handle = open(self.paths.pop(0), "rb")
            data = self.handle.read(size - len(out))
            if not data:
                self.handle.close()
                self.handle = None
                continue
            out.extend(data)
        return bytes(out)

    def close(self):
        if self.handle is not None:
            self.handle.close()


def open_sealed(key, reader, out):
    """Decrypts an SFBK v1 stream; every chunk is verified before its plaintext is written."""
    header = reader.read(HEADER_SIZE)
    if len(header) < HEADER_SIZE or header[:5] != MAGIC:
        raise BackupError("not a SocField backup (SFBK v1) file")
    if header[5:13] != key_id(key):
        raise BackupError("this backup was encrypted with key %s, not with the key given (%s)" % (format_key_id(header[5:13]), format_key_id(key_id(key))))
    chunk = struct.unpack(">I", header[29:33])[0]
    if chunk < 1024 or chunk > 64 * 1024 * 1024:
        raise BackupError("invalid chunk size in the header")
    aead = gcm(hkdf(key, header[13:29], b"socfield-backup-v1 file key"))
    counter = 0
    current = reader.read(chunk + TAG_SIZE)
    total = 0
    while True:
        following = reader.read(chunk + TAG_SIZE) if len(current) == chunk + TAG_SIZE else b""
        final = not following
        plain = aead.decrypt(_nonce(counter, final), current, header)
        out.write(plain)
        total += len(plain)
        counter += 1
        if final:
            return total
        current = following


def decrypt_files(key, parts, out_path):
    tmp = out_path + ".partial"
    reader = _JoinedReader(parts)
    try:
        with open(tmp, "wb") as out:
            total = open_sealed(key, reader, out)
        os.replace(tmp, out_path)
        return total
    except Exception:
        _unlink(tmp)
        raise
    finally:
        reader.close()


def _unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass


# --------------------------------------------------------------------------------------------
# HTTPS helpers (no redirects, verified TLS, streamed bodies)
# --------------------------------------------------------------------------------------------
def _https(host, port=443, timeout=300):
    import http.client
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())


def _send_stream(conn, method, path, headers, head=b"", file_path=None, tail=b""):
    size = len(head) + len(tail) + (os.path.getsize(file_path) if file_path else 0)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for name, value in headers:
        conn.putheader(name, value)
    conn.putheader("Content-Length", str(size))
    conn.endheaders()
    if head:
        conn.send(head)
    if file_path:
        with open(file_path, "rb") as handle:
            while True:
                block = handle.read(256 * 1024)
                if not block:
                    break
                conn.send(block)
    if tail:
        conn.send(tail)
    response = conn.getresponse()
    return response.status, response.read(1024 * 1024), response


# --------------------------------------------------------------------------------------------
# Telegram forum topics (one topic per kind: Database, Web Code, Server Configs, Audit Logs)
# --------------------------------------------------------------------------------------------
class Telegram(object):
    def __init__(self, cfg):
        self.token = str(cfg.get("bot_token") or "")
        self.chat = str(cfg.get("chat_id") or "")
        topics = cfg.get("topics") if isinstance(cfg.get("topics"), dict) else {}
        self.topics = {}
        for kind in KINDS:
            try:
                self.topics[kind] = max(0, int(topics.get(kind) or 0))
            except (TypeError, ValueError):
                self.topics[kind] = 0
        if not re.match(r"^\d{5,15}:[A-Za-z0-9_-]{30,64}$", self.token) or not re.match(r"^-?\d{1,20}$", self.chat):
            raise BackupError("telegram bot token or chat id is malformed")
        self.last_send = 0.0

    def _call(self, method, fields, file_path=None, file_name=None):
        boundary = "sfbk" + os.urandom(12).hex()
        head = b""
        for key, value in fields.items():
            head += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (boundary, key, value)).encode("utf-8")
        tail = b""
        if file_path:
            head += ("--%s\r\nContent-Disposition: form-data; name=\"document\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                     % (boundary, file_name)).encode("utf-8")
            tail = b"\r\n"
        tail += ("--%s--\r\n" % boundary).encode("ascii")
        delay = 2.0
        last = "telegram request failed"
        for _attempt in range(4):
            wait = 3.2 - (time.time() - self.last_send)   # a bot may post about 20 messages a minute into one group
            if wait > 0:
                time.sleep(wait)
            self.last_send = time.time()
            conn = _https(TELEGRAM_HOST, timeout=600)
            try:
                status, body, _resp = _send_stream(conn, "POST", "/bot%s/%s" % (self.token, method),
                                                   [("Host", TELEGRAM_HOST), ("User-Agent", "SocField-Backup/" + WORKER_VERSION),
                                                    ("Content-Type", "multipart/form-data; boundary=" + boundary)], head, file_path, tail)
            except (OSError, ssl.SSLError) as error:
                last = "telegram connection failed (%s)" % type(error).__name__
                time.sleep(delay)
                delay *= 2
                continue
            finally:
                conn.close()
            try:
                reply = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                reply = {}
            if status == 200 and reply.get("ok") is True:
                return reply.get("result") or {}
            if status == 429:
                try:
                    delay = float((reply.get("parameters") or {}).get("retry_after", delay))
                except (TypeError, ValueError):
                    pass
                time.sleep(min(max(delay, 1.0), 90.0))
                last = "telegram rate limit"
                continue
            last = "telegram HTTP %d: %s" % (status, str(reply.get("description", ""))[:120])
            if 400 <= status < 500:
                break
            time.sleep(delay)
            delay *= 2
        raise BackupError(last)

    def topic(self, kind):
        return self.topics.get(kind, 0)

    def send_file(self, kind, path, caption):
        fields = {"chat_id": self.chat, "caption": caption[:1000], "disable_notification": "true"}
        if self.topic(kind) > 0:
            fields["message_thread_id"] = str(self.topic(kind))
        result = self._call("sendDocument", fields, path, os.path.basename(path))
        return int(result.get("message_id") or 0)

    def send_text(self, kind, text):
        fields = {"chat_id": self.chat, "text": text[:4000], "disable_notification": "true"}
        if self.topic(kind) > 0:
            fields["message_thread_id"] = str(self.topic(kind))
        result = self._call("sendMessage", fields)
        return int(result.get("message_id") or 0)

    def delete(self, message_id):
        self._call("deleteMessage", {"chat_id": self.chat, "message_id": str(int(message_id))})


# --------------------------------------------------------------------------------------------
# bring-your-own Cloudflare R2 / AWS S3 / S3-compatible bucket (AWS Signature V4, no SDK)
# --------------------------------------------------------------------------------------------
def _quote(text, safe="-_.~"):
    import urllib.parse
    return urllib.parse.quote(text, safe=safe)


class S3(object):
    def __init__(self, cfg):
        import urllib.parse
        endpoint = str(cfg.get("endpoint") or "")
        parts = urllib.parse.urlsplit(endpoint)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.username:
            raise BackupError("bucket endpoint must be a plain https:// origin")
        self.bucket = str(cfg.get("bucket") or "")
        if not re.match(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", self.bucket):
            raise BackupError("bucket name is invalid")
        self.region = str(cfg.get("region") or "auto")
        if not re.match(r"^[a-z0-9-]{2,32}$", self.region):
            raise BackupError("bucket region is invalid")
        self.access = str(cfg.get("access_key_id") or "")
        self.secret = str(cfg.get("secret_access_key") or "")
        if not self.access or not self.secret:
            raise BackupError("bucket credentials are missing")
        self.prefix = str(cfg.get("prefix") or "").strip("/")
        self.path_style = cfg.get("path_style") is not False
        self.port = parts.port or 443
        base = parts.hostname.lower()
        self.host = base if self.path_style else self.bucket + "." + base
        self.host_header = self.host if self.port == 443 else "%s:%d" % (self.host, self.port)

    def key(self, *segments):
        return "/".join([s.strip("/") for s in ((self.prefix,) + segments) if s and s.strip("/")])

    def _request(self, method, key="", query=None, file_path=None, body=b"", payload_hash=None):
        query = query or {}
        uri = ("/" + _quote(self.bucket) if self.path_style else "") + ("/" + _quote(key, "-_.~/") if key else ("" if self.path_style else "/"))
        if not uri:
            uri = "/"
        canonical_query = "&".join("%s=%s" % (_quote(k), _quote(str(v))) for k, v in sorted(query.items()))
        if payload_hash is None:
            payload_hash = hashlib.sha256(body).hexdigest()
        now = time.gmtime()
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
        day = amz_date[:8]
        canonical = "\n".join([method, uri, canonical_query, "host:" + self.host_header, "x-amz-content-sha256:" + payload_hash,
                               "x-amz-date:" + amz_date, "", "host;x-amz-content-sha256;x-amz-date", payload_hash])
        scope = "%s/%s/s3/aws4_request" % (day, self.region)
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()])
        signing = ("AWS4" + self.secret).encode("utf-8")
        for part in (day, self.region, "s3", "aws4_request"):
            signing = hmac.new(signing, part.encode("utf-8"), hashlib.sha256).digest()
        signature = hmac.new(signing, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers = [("Host", self.host_header), ("x-amz-date", amz_date), ("x-amz-content-sha256", payload_hash),
                   ("Authorization", "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s"
                    % (self.access, scope, signature)), ("User-Agent", "SocField-Backup/" + WORKER_VERSION)]
        conn = _https(self.host, self.port, timeout=600)
        try:
            return _send_stream(conn, method, uri + ("?" + canonical_query if canonical_query else ""), headers, body, file_path)[:2]
        finally:
            conn.close()

    @staticmethod
    def _error(status, body):
        match = re.search(rb"<Code>([A-Za-z]{1,48})</Code>", body or b"")
        return "bucket HTTP %d %s" % (status, match.group(1).decode("ascii") if match else "")

    def put_file(self, key, path):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        last = ""
        for attempt in range(3):
            try:
                status, body = self._request("PUT", key, file_path=path, payload_hash=digest.hexdigest())
            except (OSError, ssl.SSLError) as error:
                last = "bucket connection failed (%s)" % type(error).__name__
            else:
                if 200 <= status < 300:
                    return
                last = self._error(status, body)
                if 400 <= status < 500 and status != 429:
                    break
            time.sleep(2 * (attempt + 1))
        raise BackupError(last.strip())

    def put_bytes(self, key, data):
        status, body = self._request("PUT", key, body=data)
        if not 200 <= status < 300:
            raise BackupError(self._error(status, body).strip())

    def delete(self, key):
        status, body = self._request("DELETE", key)
        if not (200 <= status < 300 or status == 404):
            raise BackupError(self._error(status, body).strip())

    def list(self, prefix):
        """[(key, ...)] of every object under prefix (ListObjectsV2, paged)."""
        import xml.etree.ElementTree as ET
        keys, token = [], None
        for _page in range(200):
            query = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
            if token:
                query["continuation-token"] = token
            status, body = self._request("GET", "", query)
            if status != 200:
                raise BackupError(self._error(status, body).strip())
            root = ET.fromstring(body)
            ns = root.tag[:root.tag.index("}") + 1] if root.tag.startswith("{") else ""
            for item in root.findall(ns + "Contents"):
                key = item.findtext(ns + "Key")
                if key:
                    keys.append(key)
            if (root.findtext(ns + "IsTruncated") or "").lower() != "true":
                break
            token = root.findtext(ns + "NextContinuationToken")
            if not token:
                break
        return keys


# --------------------------------------------------------------------------------------------
# sources: database dumps and file archives, produced as streams
# --------------------------------------------------------------------------------------------
def _tool(name):
    custom = os.environ.get("SF_BACKUP_BIN_DIR", "")
    exe = name + (".exe" if WINDOWS else "")
    if custom and os.path.isfile(os.path.join(custom, exe)):
        return os.path.join(custom, exe)
    found = shutil.which(name)
    if found:
        return found
    if WINDOWS:
        import glob
        roots = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        for root in roots:
            for pattern in ("MySQL\\*\\bin", "MariaDB*\\bin", "PostgreSQL\\*\\bin"):
                for folder in sorted(glob.glob(os.path.join(root, pattern)), reverse=True):
                    if os.path.isfile(os.path.join(folder, exe)):
                        return os.path.join(folder, exe)
    return None


def tools():
    return {name: _tool(name) is not None for name in ("mysqldump", "mysql", "pg_dump", "psql")}


def _db_name_ok(name):
    return bool(re.match(r"^[A-Za-z0-9_$-]{1,64}$", name))


def _checked_output(cmd, env=None):
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                timeout=120, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BackupError("%s could not run (%s)" % (os.path.basename(cmd[0]), type(error).__name__))
    if result.returncode != 0:
        lines = result.stderr.decode("utf-8", "replace").strip().splitlines()
        raise BackupError("%s failed: %s" % (os.path.basename(cmd[0]), (lines[-1] if lines else "exit %d" % result.returncode)[:200]))
    return result.stdout.decode("utf-8", "replace")


def _pgpass_target(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    fields = re.split(r"(?<!\\):", line)
                    if len(fields) >= 5:
                        host = fields[0] if fields[0] != "*" else "127.0.0.1"
                        port = fields[1] if fields[1] not in ("*", "") else "5432"
                        return host, port, fields[3]
    except OSError:
        pass
    raise BackupError("PostgreSQL credentials file %s is missing or empty (format host:port:*:user:password)" % path)


class DatabaseSource(object):
    """mysqldump / pg_dump, credentials from a local file only (the hub never receives a database password)."""

    def __init__(self, engine, names, db_cnf, pgpass):
        self.engine = engine
        self.names = names
        self.db_cnf = db_cnf
        self.pgpass = pgpass

    def databases(self):
        if self.engine == "mysql":
            if not os.path.isfile(self.db_cnf):
                raise BackupError("MySQL credentials file %s is missing ([client] user=..., password=..., host=127.0.0.1)" % self.db_cnf)
            client = _tool("mysql")
            if not client or not _tool("mysqldump"):
                raise BackupError("mysqldump / mysql are not installed (or set SF_BACKUP_BIN_DIR)")
            if self.names != ["ALL"]:
                return [n for n in self.names if _db_name_ok(n)]
            listing = _checked_output([client, "--defaults-extra-file=" + self.db_cnf, "-N", "-B", "-e", "SHOW DATABASES"])
            return [n.strip() for n in listing.splitlines() if _db_name_ok(n.strip()) and n.strip().lower() not in MYSQL_SKIP]
        if self.engine == "postgres":
            host, port, user = _pgpass_target(self.pgpass)
            psql = _tool("psql")
            if not psql or not _tool("pg_dump"):
                raise BackupError("pg_dump / psql are not installed (or set SF_BACKUP_BIN_DIR)")
            if self.names != ["ALL"]:
                return [n for n in self.names if _db_name_ok(n)]
            listing = _checked_output([psql, "-h", host, "-p", port, "-U", user, "-d", "postgres", "-w", "-A", "-t", "-c",
                                       "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1"], self._pg_env())
            return [n.strip() for n in listing.splitlines() if _db_name_ok(n.strip())]
        raise BackupError("database engine %s is not supported" % self.engine)

    def _pg_env(self):
        env = dict(os.environ)
        env["PGPASSFILE"] = self.pgpass
        env["PGCONNECT_TIMEOUT"] = "15"
        return env

    def dump(self, name, sink):
        """Streams one database into sink (gzip for MySQL; pg_dump -Fc is already compressed). Returns the plaintext suffix."""
        import gzip
        if self.engine == "mysql":
            cmd = [_tool("mysqldump"), "--defaults-extra-file=" + self.db_cnf, "--single-transaction", "--quick", "--routines",
                   "--events", "--triggers", "--hex-blob", "--no-tablespaces", "--databases", name]
            env, suffix = None, "sql.gz"
        else:
            host, port, user = _pgpass_target(self.pgpass)
            cmd = [_tool("pg_dump"), "-h", host, "-p", port, "-U", user, "-w", "-Fc", "-d", name]
            env, suffix = self._pg_env(), "pgdump"
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, creationflags=NO_WINDOW)
        errors = []

        def drain():
            data = proc.stderr.read()
            errors.append(data[-2000:] if data else b"")

        reader = threading.Thread(target=drain)
        reader.daemon = True
        reader.start()
        try:
            target = gzip.GzipFile(filename="", mode="wb", fileobj=sink, mtime=0) if suffix == "sql.gz" else sink
            for block in iter(lambda: proc.stdout.read(256 * 1024), b""):
                target.write(block)
            if target is not sink:
                target.close()
        finally:
            proc.stdout.close()
            code = proc.wait()
            reader.join(10)
        if code != 0:
            lines = (errors[0] if errors else b"").decode("utf-8", "replace").strip().splitlines()
            raise BackupError("%s failed for %s: %s" % (os.path.basename(cmd[0]), name, (lines[-1] if lines else "exit %d" % code)[:200]))
        return suffix


class _FixedReader(object):
    """Exactly `size` bytes of a file that may change while it is read (padded or cut), so the tar stream stays valid."""

    def __init__(self, handle, size):
        self.handle = handle
        self.left = size

    def read(self, size=-1):
        if self.left <= 0:
            return b""
        want = self.left if size is None or size < 0 else min(size, self.left)
        data = self.handle.read(want)
        if len(data) < want:
            data += b"\x00" * (want - len(data))
        self.left -= len(data)
        return data


def _arcname(path):
    drive, rest = os.path.splitdrive(path)
    rest = rest.replace("\\", "/").lstrip("/")
    return (drive.rstrip(":") + "/" + rest) if drive else rest


def archive_paths(paths, sink, deny, excludes, log):
    """tar.gz of the given folders / files into sink; unreadable entries are skipped and counted, never fatal."""
    import fnmatch
    import tarfile
    counts = {"files": 0, "skipped": 0}
    tar = tarfile.open(fileobj=sink, mode="w|gz", format=tarfile.PAX_FORMAT)

    def denied(path):
        real = os.path.normcase(os.path.realpath(path))
        return any(real == d or real.startswith(d.rstrip(os.sep) + os.sep) for d in deny)

    def excluded(name):
        return name in SKIP_DIRS or any(fnmatch.fnmatch(name, pattern) for pattern in excludes)

    def add(path):
        if denied(path):
            return
        try:
            info = tar.gettarinfo(path, _arcname(path))
        except OSError:
            counts["skipped"] += 1
            return
        if info is None or not (info.isfile() or info.isdir() or info.issym()):
            return
        if info.isfile():
            try:
                with open(path, "rb") as handle:
                    tar.addfile(info, _FixedReader(handle, info.size))
                counts["files"] += 1
            except OSError:
                counts["skipped"] += 1
        else:
            tar.addfile(info)

    try:
        for root_path in paths:
            if not os.path.exists(root_path):
                log("backup source missing, skipped: %s" % root_path)
                counts["skipped"] += 1
                continue
            if os.path.isfile(root_path) or os.path.islink(root_path):
                add(root_path)
                continue
            for current, dirs, files in os.walk(root_path, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not excluded(d) and not denied(os.path.join(current, d)))
                add(current)
                for name in sorted(files):
                    if not excluded(name):
                        add(os.path.join(current, name))
    finally:
        tar.close()
    return counts


def _archive(paths, sink, deny, excludes):
    counts = archive_paths(paths, sink, deny, excludes, _log)
    if counts["skipped"]:
        _log("%d unreadable or missing entr%s skipped" % (counts["skipped"], "y" if counts["skipped"] == 1 else "ies"))
    return "tar.gz"


def _clean_path(path):
    if not isinstance(path, str) or not path or len(path) > 512 or re.search(r"[\x00-\x1f]", path):
        return None
    norm = os.path.normpath(path)
    if not os.path.isabs(norm) or ".." in re.split(r"[\\/]", path):
        return None
    drive, rest = os.path.splitdrive(norm)
    if rest in ("/", "\\", ""):
        return None
    return norm


# --------------------------------------------------------------------------------------------
# a run: every source -> sealed parts -> channels, then retention
# --------------------------------------------------------------------------------------------
def _slug(text, limit=48):
    clean = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text or "")).strip("-.")
    return (clean or "host")[:limit]


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _human(size):
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return "%.1f %s" % (value, unit)
        value /= 1024
    return "%d B" % size


class _Lock(object):
    """Exclusive lock on a file in the state directory: the agent sees a run is in progress, even after it restarts."""

    def __init__(self, path):
        self.path = path
        self.handle = None

    def acquire(self):
        try:
            self.handle = open(self.path, "a+b")
        except OSError:
            return False
        try:
            if WINDOWS:
                import msvcrt
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except (OSError, IOError):
            self.handle.close()
            self.handle = None
            return False

    def release(self):
        if self.handle is None:
            return
        try:
            if WINDOWS:
                import msvcrt
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        except (OSError, IOError):
            pass
        self.handle.close()
        self.handle = None


def _write_private(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(tmp, path)


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


class Run(object):
    def __init__(self, job):
        self.job = job
        self.policy = job.get("policy") if isinstance(job.get("policy"), dict) else {}
        self.state_dir = str(job.get("state_dir") or ".")
        self.work = os.path.join(self.state_dir, "backup-work")
        self.uid = str(job.get("uid") or os.urandom(8).hex())
        self.host = _slug(job.get("host") or "host")
        self.started = time.time()
        self.folder = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.started)) + "-" + self.uid
        self.artifacts = []
        self.messages = []
        self.errors = []
        self.telegram = None
        self.s3 = None
        self.channel_errors = {}

    def channels(self):
        tg = self.policy.get("telegram") if isinstance(self.policy.get("telegram"), dict) else {}
        if tg.get("enabled") is True:
            try:
                self.telegram = Telegram(tg)
            except BackupError as error:
                self.channel_errors["telegram"] = str(error)
        s3 = self.policy.get("s3") if isinstance(self.policy.get("s3"), dict) else {}
        if s3.get("enabled") is True:
            try:
                self.s3 = S3(s3)
            except BackupError as error:
                self.channel_errors["s3"] = str(error)
        if self.telegram is None and self.s3 is None:
            raise BackupError("no delivery channel is configured: " + ("; ".join(self.channel_errors.values()) or "enable Telegram or a bucket in /console"))

    def deliver(self, artifact, kind, path, index):
        name = os.path.basename(path)
        if self.telegram is not None and artifact["telegram"] != "failed":
            caption = "SocField backup | %s | %s %s | %s | part %03d | run %s" % (self.host, KIND_LABEL[kind], artifact["name"], _now_iso(), index, self.uid[:8])
            try:
                message = self.telegram.send_file(kind, path, caption)
                if message:
                    self.messages.append(message)
                artifact["telegram"] = "ok"
            except BackupError as error:
                artifact["telegram"] = "failed"
                artifact["error"] = ("telegram: %s" % error)[:240]
        if self.s3 is not None and artifact["s3"] != "failed":
            try:
                self.s3.put_file(self.s3.key(self.host, self.folder, name), path)
                artifact["s3"] = "ok"
            except BackupError as error:
                artifact["s3"] = "failed"
                artifact["error"] = ("bucket: %s" % error)[:240]
        _unlink(path)

    def produce(self, key, kind, name, file_name, writer_fn):
        artifact = {"kind": kind, "name": name[:120], "file": "", "plain": "", "bytes": 0, "sha256": "", "parts": 0,
                    "telegram": "off" if self.telegram is None else "pending", "s3": "off" if self.s3 is None else "pending", "error": ""}
        sealed = SealedWriter(key, self.work, file_name, lambda path, index: self.deliver(artifact, kind, path, index))
        try:
            artifact["plain"] = writer_fn(sealed) or ""
            sealed.close()
        except Exception as error:
            sealed.abort()
            artifact["error"] = str(error)[:240] or type(error).__name__
            artifact["telegram"] = "failed" if artifact["telegram"] != "off" else "off"
            artifact["s3"] = "failed" if artifact["s3"] != "off" else "off"
        artifact.update({"file": file_name, "bytes": sealed.size, "sha256": sealed.digest.hexdigest(), "parts": sealed.parts})
        for channel in ("telegram", "s3"):
            if artifact[channel] == "pending":
                artifact[channel] = "failed"
        self.artifacts.append(artifact)
        _log("%s %s: %s, %d part(s), telegram %s, bucket %s%s" % (kind, name, _human(sealed.size), sealed.parts, artifact["telegram"],
                                                                   artifact["s3"], (" (" + artifact["error"] + ")") if artifact["error"] else ""))

    def execute(self):
        key = load_key(str(self.job.get("key_file") or default_paths()["key"]))
        self.key_id = key_id(key)
        self.channels()
        if os.path.isdir(self.work):
            shutil.rmtree(self.work, ignore_errors=True)
        os.makedirs(self.work, 0o700)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.started))
        sources = self.policy.get("sources") if isinstance(self.policy.get("sources"), dict) else {}
        wanted = str(self.job.get("only") or "all")
        # Never archived: the agent's state (and this run's own parts), the key and database credential files, the SocField config
        # folder, and the kernel's pseudo file systems.
        local = [self.state_dir, os.path.dirname(default_paths()["key"])] + [str(self.job.get(k) or "") for k in ("key_file", "db_cnf", "pgpass")]
        deny = [os.path.normcase(os.path.realpath(p)) for p in local + ([] if WINDOWS else ["/proc", "/sys", "/dev", "/run"]) if p]
        excludes = [str(e)[:64] for e in (sources.get("exclude") or [])[:50] if isinstance(e, str) and e]
        try:
            db = sources.get("database") if isinstance(sources.get("database"), dict) else {}
            engine = str(db.get("engine") or "none")
            if engine in ("mysql", "postgres") and wanted in ("all", "database"):
                names = [str(n) for n in (db.get("databases") or ["ALL"])][:100] or ["ALL"]
                source = DatabaseSource(engine, names, str(self.job.get("db_cnf") or default_paths()["db_cnf"]),
                                        str(self.job.get("pgpass") or default_paths()["pgpass"]))
                try:
                    databases = source.databases()
                except BackupError as error:
                    databases = []
                    self.errors.append("database: %s" % error)
                for name in databases:
                    plain = "sql.gz" if engine == "mysql" else "pgdump"
                    self.produce(key, "database", name, "db-%s-%s.%s.sfbk" % (_slug(name, 64), stamp, plain),
                                 lambda sink, n=name: source.dump(n, sink))
            for kind in ("web", "config", "logs"):
                if wanted not in ("all", kind):
                    continue
                paths = [p for p in (_clean_path(x) for x in (sources.get(kind) or [])[:20]) if p]
                if not paths:
                    continue
                self.produce(key, kind, "%d path(s)" % len(paths), "%s-%s-%s.tar.gz.sfbk" % (kind, self.host, stamp),
                             lambda sink, ps=paths: _archive(ps, sink, deny, excludes))
        finally:
            shutil.rmtree(self.work, ignore_errors=True)

    def status(self):
        if not self.artifacts:
            return "failed"
        bad = [a for a in self.artifacts if a["error"] or "failed" in (a["telegram"], a["s3"])]
        if not bad and not self.errors:
            return "ok"
        return "failed" if len(bad) == len(self.artifacts) else "partial"

    def summary(self, status):
        lines = ["SocField backup %s | %s | run %s | %s" % (status.upper(), self.host, self.uid[:8], _now_iso()),
                 "Key %s (AES-256-GCM, held only on this server)" % format_key_id(self.key_id)]
        for a in self.artifacts:
            lines.append("%s %s | %s | %d part(s) | %s | sha256 %s%s" % ("OK " if not a["error"] else "ERR", KIND_LABEL[a["kind"]], a["name"],
                                                                         a["parts"], _human(a["bytes"]), a["sha256"][:16], (" | " + a["error"]) if a["error"] else ""))
        for error in self.errors:
            lines.append("ERR " + error[:240])
        lines.append("Restore: download every .partNNN of a file, then: python3 backup_worker.py decrypt OUTPUT FILE.part001 FILE.part002 ...")
        return "\n".join(lines)[:3900]

    def prune(self):
        """Retention: delete this host's run folders older than retention_days. Only after a fully successful run."""
        try:
            days = max(1, min(3650, int(self.policy.get("retention_days") or 30)))
        except (TypeError, ValueError):
            days = 30
        cutoff = time.time() - days * 86400
        pruned = {"s3": 0, "telegram": 0, "failed": 0}
        if self.s3 is not None:
            try:
                base = self.s3.key(self.host) + "/"
                for key in self.s3.list(base):
                    folder = key[len(base):].split("/", 1)[0]
                    match = RUN_FOLDER.match(folder)
                    if not match or folder == self.folder:
                        continue
                    try:
                        when = calendar.timegm(time.strptime(match.group(1), "%Y%m%dT%H%M%SZ"))
                    except ValueError:
                        continue
                    if when < cutoff:
                        try:
                            self.s3.delete(key)
                            pruned["s3"] += 1
                        except BackupError:
                            pruned["failed"] += 1
            except (BackupError, ValueError) as error:
                _log("bucket retention skipped: %s" % error)
        index_path = os.path.join(self.state_dir, "backup_index.json")
        index = _read_json(index_path) or {}
        runs = [r for r in (index.get("runs") or []) if isinstance(r, dict)]
        keep = []
        for run in runs:
            if float(run.get("at") or 0) < cutoff and self.telegram is not None:
                for message in (run.get("messages") or [])[:400]:
                    try:
                        self.telegram.delete(int(message))   # Telegram may refuse old messages; the run leaves the index anyway
                        pruned["telegram"] += 1
                    except (BackupError, TypeError, ValueError):
                        pruned["failed"] += 1
            elif float(run.get("at") or 0) >= cutoff:
                keep.append(run)
        if self.messages:
            keep.append({"uid": self.uid, "at": int(self.started), "messages": self.messages[:400]})
        try:
            _write_private(index_path, {"runs": keep[-500:]})
        except OSError:
            pass
        return pruned


def run_job(job, result_path):
    run = Run(job)
    result = {"uid": run.uid, "trigger": str(job.get("trigger") or "manual"), "command_id": job.get("command_id"),
              "started_at": int(run.started), "worker": WORKER_VERSION, "crypto": crypto_backend(), "object_prefix": "",
              "key_id": "", "artifacts": [], "errors": [], "pruned": {}}
    try:
        run.execute()
        result["key_id"] = run.key_id.hex()
        status = run.status()
        if run.s3 is not None:
            result["object_prefix"] = run.s3.key(run.host, run.folder) + "/"
        if run.telegram is not None:
            try:
                run.telegram.send_text("logs", run.summary(status))
            except BackupError as error:
                run.errors.append("telegram summary: %s" % error)
        if status == "ok":
            result["pruned"] = run.prune()
        elif run.messages:
            index_path = os.path.join(run.state_dir, "backup_index.json")
            index = _read_json(index_path) or {}
            runs = [r for r in (index.get("runs") or []) if isinstance(r, dict)][-499:]
            runs.append({"uid": run.uid, "at": int(run.started), "messages": run.messages[:400]})
            try:
                _write_private(index_path, {"runs": runs})
            except OSError:
                pass
    except BackupError as error:
        run.errors.append(str(error))
        status = "failed"
    except Exception as error:   # the agent must always get a report
        run.errors.append("unexpected %s: %s" % (type(error).__name__, error))
        status = "failed"
    result.update({"status": status, "finished_at": int(time.time()), "artifacts": run.artifacts[:60],
                   "errors": [e[:300] for e in (run.errors + ["%s: %s" % kv for kv in run.channel_errors.items()])][:10]})
    _write_private(result_path, result)
    _log("run %s finished: %s" % (run.uid, status))
    return 0 if status == "ok" else 1


def test_job(job, result_path):
    """Channel test from this server: one message per Telegram topic and a write + delete in the bucket."""
    policy = job.get("policy") if isinstance(job.get("policy"), dict) else {}
    host = _slug(job.get("host") or "host")
    notes, ok = [], True
    try:
        notes.append("key %s" % format_key_id(key_id(load_key(str(job.get("key_file") or default_paths()["key"])))))
    except BackupError:
        notes.append("key MISSING (run backup_worker.py keygen)")
        ok = False
    notes.append("crypto " + (crypto_backend() or "MISSING"))
    ok = ok and bool(crypto_backend())
    tg = policy.get("telegram") if isinstance(policy.get("telegram"), dict) else {}
    if tg.get("enabled") is True:
        try:
            client = Telegram(tg)
            passed = 0
            for kind in KINDS:
                try:
                    client.send_text(kind, "SocField backup channel test from %s: this topic receives %s." % (host, KIND_LABEL[kind]))
                    passed += 1
                except BackupError as error:
                    notes.append("telegram %s: %s" % (kind, str(error)[:60]))
            notes.append("telegram %d/4 topics" % passed)
            ok = ok and passed == 4
        except BackupError as error:
            notes.append("telegram: %s" % error)
            ok = False
    s3 = policy.get("s3") if isinstance(policy.get("s3"), dict) else {}
    if s3.get("enabled") is True:
        try:
            client = S3(s3)
            probe = client.key(host, ".socfield-write-test")
            client.put_bytes(probe, b"SocField backup write test\n")
            client.delete(probe)
            notes.append("bucket write+delete ok")
        except BackupError as error:
            notes.append("bucket: %s" % error)
            ok = False
    if tg.get("enabled") is not True and s3.get("enabled") is not True:
        notes.append("no channel enabled")
        ok = False
    _write_private(result_path, {"test": True, "command_id": job.get("command_id"), "ok": ok, "message": "; ".join(notes)[:300]})
    return 0 if ok else 1


# --------------------------------------------------------------------------------------------
# BackupManager: embedded by socfield-agent.py and socfield-win-agent.py
# --------------------------------------------------------------------------------------------
class BackupManager(object):
    """Hub policy in memory, schedule, one worker process at a time, results for the next ingest batch."""

    def __init__(self, state_dir, host, log, key_file=None, db_cnf=None, pgpass=None):
        defaults = default_paths()
        self.state_dir = state_dir
        self.host = host
        self.log = log
        self.key_file = key_file or os.environ.get("SF_BACKUP_KEY_FILE") or defaults["key"]
        self.db_cnf = db_cnf or os.environ.get("SF_BACKUP_DB_CNF") or defaults["db_cnf"]
        self.pgpass = pgpass or os.environ.get("SF_BACKUP_PGPASS") or defaults["pgpass"]
        self.policy = None           # the hub's policy while backups are enabled for this server
        self.config = None           # the latest policy even when disabled (the channel test works before the first backup)
        self.rev = ""
        self.proc = None
        self.running = None          # {"uid", "trigger", "command_id", "test", "started_at"}
        self.results = []
        self.reports = []
        self.last_error = ""
        self.lock_path = os.path.join(state_dir, "backup.lock")
        self.result_path = os.path.join(state_dir, "backup_result.json")
        self.schedule_path = os.path.join(state_dir, "backup_schedule.json")
        self.next_key_check = 0.0
        self.key_hex = ""
        self.tools = {}
        self.next_tools_check = 0.0
        self._collect_finished()

    # ---- hub configuration --------------------------------------------------------------
    def configure(self, cfg):
        if not isinstance(cfg, dict) or not isinstance(cfg.get("rev"), str) or not re.match(r"^[a-f0-9]{16}$", cfg["rev"]):
            return
        self.rev = cfg["rev"]
        self.config = cfg if isinstance(cfg.get("telegram"), dict) or isinstance(cfg.get("s3"), dict) else None
        self.policy = cfg if cfg.get("enabled") is True and self.config is not None else None

    def capabilities(self):
        return {"backup": True, "backup_key": bool(self._key_hex()), "backup_crypto": bool(crypto_backend())}

    def _key_hex(self):
        now = time.time()
        if now >= self.next_key_check:
            self.next_key_check = now + 300
            try:
                self.key_hex = key_id(load_key(self.key_file)).hex()
            except BackupError:
                self.key_hex = ""
        return self.key_hex

    def status(self):
        running = self.running is not None and not self.running.get("test")
        if time.time() >= self.next_tools_check:
            self.next_tools_check = time.time() + 600
            self.tools = tools()
        return {"worker": WORKER_VERSION, "state": "running" if running else ("idle" if self._key_hex() else "key_missing"),
                "run_uid": self.running["uid"] if running else None, "started_at": self.running["started_at"] if running else None,
                "key_id": self._key_hex(), "crypto": crypto_backend(), "tools": self.tools, "rev": self.rev or "0" * 16,
                "last_error": self.last_error[:200]}

    # ---- scheduling ---------------------------------------------------------------------
    def _slot(self, now):
        schedule = self.policy.get("schedule") if isinstance(self.policy.get("schedule"), dict) else DEFAULT_SCHEDULE
        try:
            hours = int(schedule.get("interval_hours") or 24)
            hour = int(schedule.get("hour_utc") or 0) % 24
        except (TypeError, ValueError):
            hours, hour = 24, 2
        hours = hours if hours in INTERVALS else 24
        return int((now - hour * 3600) // (hours * 3600)), "%d/%d" % (hours, hour)

    def tick(self):
        self._collect_finished()
        if self.policy is None or self.running is not None:
            return
        now = time.time()
        slot, shape = self._slot(now)
        stored = _read_json(self.schedule_path) or {}
        if stored.get("shape") != shape or not isinstance(stored.get("slot"), int):
            self._save_slot(slot, shape)   # a new or changed schedule waits for its next slot instead of firing at once
            return
        if slot > stored["slot"]:
            self._save_slot(slot, shape)
            started, message = self.start("schedule", None, "all")
            if not started:
                self.log("scheduled backup skipped: %s" % message)

    def _save_slot(self, slot, shape):
        try:
            _write_private(self.schedule_path, {"slot": slot, "shape": shape})
        except OSError as error:
            self.log("backup schedule state not saved: %s" % error)

    # ---- worker processes -----------------------------------------------------------------
    def _busy(self):
        if self.running is not None:
            return True
        probe = _Lock(self.lock_path)
        if probe.acquire():
            probe.release()
            return False
        return True

    def start(self, trigger, command_id, only="all", test=False):
        policy = self.config if test else self.policy
        if policy is None:
            return False, ("no backup channel is saved for this server yet" if test else "backups are not enabled for this server in /console")
        if self._busy():
            return False, "a backup is already running on this server"
        if not test and not self._key_hex():
            return False, "the backup key is missing on this server (run: backup_worker.py keygen)"
        uid = os.urandom(8).hex()
        job = {"uid": uid, "trigger": trigger, "command_id": command_id, "only": only, "policy": policy, "state_dir": self.state_dir,
               "host": self.host, "key_file": self.key_file, "db_cnf": self.db_cnf, "pgpass": self.pgpass}
        _unlink(self.result_path)
        cmd = [sys.executable, os.path.abspath(__file__), "test-job" if test else "run-job", "--result", self.result_path, "--lock", self.lock_path]
        try:
            # Low impact: below-normal priority on Windows; on Linux the agent's cgroup (CPUQuota, MemoryMax) already caps it and the
            # seccomp filter forbids setpriority, so no nice() here.
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=None, close_fds=True,
                                         creationflags=(NO_WINDOW | BELOW_NORMAL) if WINDOWS else 0)
            self.proc.stdin.write(json.dumps(job).encode("utf-8"))
            self.proc.stdin.close()
        except (OSError, ValueError) as error:
            self.proc = None
            return False, "the backup worker could not start: %s" % error
        self.running = {"uid": uid, "trigger": trigger, "command_id": command_id, "test": test, "started_at": int(time.time())}
        return True, ("channel test started" if test else "backup started (run %s)" % uid[:8])

    def _collect_finished(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                return
            code = self.proc.returncode
            self.proc = None
        elif self.running is None:
            if self._busy() or not os.path.exists(self.result_path):
                return   # nothing of ours, or a worker started before an agent restart is still busy
            code = None
        else:
            code = None
        result = _read_json(self.result_path)
        _unlink(self.result_path)
        running, self.running = self.running, None
        if result is not None and result.get("test") is True:
            if isinstance(result.get("command_id"), int):
                self.results.append({"id": result["command_id"], "ok": result.get("ok") is True, "message": str(result.get("message", ""))[:300]})
            return
        if result is None:
            if running is None:
                return
            if running.get("test"):
                if isinstance(running.get("command_id"), int):
                    self.results.append({"id": running["command_id"], "ok": False, "message": "channel test worker exited (code %s)" % code})
                return
            result = {"uid": running["uid"], "trigger": running["trigger"], "command_id": running.get("command_id"), "status": "failed",
                      "started_at": running["started_at"], "finished_at": int(time.time()), "artifacts": [],
                      "errors": ["backup worker exited without a result (code %s)" % code], "worker": WORKER_VERSION}
        self.last_error = "; ".join(str(e) for e in (result.get("errors") or [])[:2])
        self.reports.append(result)
        self.reports = self.reports[-20:]
        self.log("backup run %s: %s" % (str(result.get("uid", ""))[:8], result.get("status")))

    # ---- agent hooks ------------------------------------------------------------------------
    def handle_command(self, command):
        """backup_run / backup_test from the signed command channel. Returns the command result (or None when it comes later)."""
        cid = command.get("id")
        kind = command.get("type")
        only = command.get("only") if command.get("only") in ("all",) + KINDS else "all"
        started, message = self.start("manual", cid if isinstance(cid, int) else None, only, test=(kind == "backup_test"))
        if kind == "backup_test" and started:
            return None   # reported when the test worker finishes
        return {"id": cid, "ok": started, "message": message} if isinstance(cid, int) else None

    def take_results(self):
        out, self.results = self.results, []
        return out

    def take_reports(self, limit=5):
        out, self.reports = self.reports[:limit], self.reports[limit:]
        return out

    def requeue_reports(self, reports):
        self.reports = list(reports or []) + self.reports


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------
def _arg(argv, name, default=None):
    if name in argv:
        index = argv.index(name)
        if index + 1 < len(argv):
            value = argv[index + 1]
            del argv[index:index + 2]
            return value
    return default


def main(argv):
    argv = list(argv)
    key_file = _arg(argv, "--key-file", os.environ.get("SF_BACKUP_KEY_FILE") or default_paths()["key"])
    force = "--force" in argv
    argv = [a for a in argv if a != "--force"]
    command = argv[0] if argv else "help"
    try:
        if command in ("run-job", "test-job"):
            result = _arg(argv, "--result")
            lock_path = _arg(argv, "--lock")
            if not result:
                raise BackupError("--result is required")
            job = json.loads(sys.stdin.read(4 * 1024 * 1024) or "{}")
            lock = _Lock(lock_path) if lock_path else None
            if lock is not None and not lock.acquire():
                raise BackupError("another backup worker holds the lock")
            try:
                return (test_job if command == "test-job" else run_job)(job, result)
            finally:
                if lock is not None:
                    lock.release()
        if command == "keygen":
            key = keygen(key_file, force)
            print("Backup key written to %s" % key_file)
            print("Fingerprint: %s" % format_key_id(key_id(key)))
            print("Store an offline copy of this key now. SocField never receives it; without it no backup can be restored.")
            print(key.hex())
            return 0
        if command == "key-id":
            print(format_key_id(key_id(load_key(key_file))))
            return 0
        if command == "decrypt":
            if len(argv) < 3:
                raise BackupError("usage: backup_worker.py decrypt OUTPUT PART [PART ...] [--key-file PATH]")
            parts = argv[2:]
            if len(parts) == 1 and not os.path.isfile(parts[0]):
                import glob
                parts = sorted(glob.glob(parts[0] + ".part*"))
            if not parts:
                raise BackupError("no part files found")
            if all(re.search(r"\.part\d{3}$", p) for p in parts):
                parts = sorted(parts)
            total = decrypt_files(load_key(key_file), parts, argv[1])
            print("Decrypted %d part(s), %s, to %s" % (len(parts), _human(total), argv[1]))
            return 0
        if command == "version":
            print("backup_worker %s (crypto: %s)" % (WORKER_VERSION, crypto_backend() or "missing"))
            return 0
    except BackupError as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    print(__doc__.strip().split("\n\n")[0])
    print("commands: keygen [--key-file PATH] [--force] | key-id | decrypt OUTPUT PART... | version")
    return 0 if command in ("help", "-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
