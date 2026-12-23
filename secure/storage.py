"""Upload validation, malware scanning and AES-256-GCM envelope encryption.

Envelope encryption: every document version gets its own random 256-bit data key (DEK).
The file is encrypted with the DEK; the DEK is encrypted ("wrapped") with the master key
(KEK) and stored in the database. Files live in a vault directory OUTSIDE the web root."""
import io, os, re, shutil, subprocess, uuid, hashlib, zipfile, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from werkzeug.utils import secure_filename

MAX_BYTES = 10 * 1024 * 1024
# Built at runtime so this source file itself is never flagged by antivirus software.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
DANGEROUS = {"php", "phtml", "exe", "dll", "js", "jsp", "asp", "aspx", "sh", "bat", "cmd", "ps1", "py",
             "html", "htm", "svg", "jar", "vbs", "msi", "com", "scr"}
# extension -> (magic-byte check, accepted declared MIME types)
ALLOWED = {
    "pdf": (lambda d: d.startswith(b"%PDF-"), {"application/pdf"}),
    "png": (lambda d: d.startswith(b"\x89PNG\r\n\x1a\n"), {"image/png"}),
    "jpg": (lambda d: d.startswith(b"\xff\xd8\xff"), {"image/jpeg"}),
    "jpeg": (lambda d: d.startswith(b"\xff\xd8\xff"), {"image/jpeg"}),
    "txt": (lambda d: _is_text(d), {"text/plain"}),
    "csv": (lambda d: _is_text(d), {"text/csv", "text/plain", "application/vnd.ms-excel"}),
    "docx": (lambda d: _is_office(d, "word/"), {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}),
    "xlsx": (lambda d: _is_office(d, "xl/"), {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}),
}


class UploadError(Exception):
    pass


class IntegrityError(Exception):
    pass


def _is_text(d):
    try:
        return b"\x00" not in d and bool(d.decode("utf-8"))
    except UnicodeDecodeError:
        return False


def _is_office(d, prefix):
    try:
        z = zipfile.ZipFile(io.BytesIO(d))
        names = z.namelist()
        if "[Content_Types].xml" not in names or not any(n.startswith(prefix) for n in names):
            return False
        return sum(i.file_size for i in z.infolist()) < 100 * 1024 * 1024  # zip-bomb guard
    except zipfile.BadZipFile:
        return False


def validate_upload(fs):
    """Return (clean_name, data). Raises UploadError with a user-safe message."""
    raw = (fs.filename or "").replace("\\", "/").split("/")[-1]      # drop any path component
    name = secure_filename(raw)                                      # drop traversal / odd characters
    if not name or "." not in name:
        raise UploadError("Choose a file with a name and one of the allowed extensions.")
    parts = name.lower().split(".")
    ext = parts[-1]
    if ext not in ALLOWED or any(p in DANGEROUS for p in parts[1:]):
        raise UploadError("This file type is not allowed. Allowed: " + ", ".join(sorted(ALLOWED)) + ".")
    data = fs.stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise UploadError("File is larger than the %d MB limit." % (MAX_BYTES // 1024 // 1024))
    if not data:
        raise UploadError("The file is empty.")
    magic_ok, mimes = ALLOWED[ext]
    if not magic_ok(data):
        raise UploadError("File content does not match its extension.")
    declared = (fs.mimetype or "").lower()
    if declared and declared != "application/octet-stream" and declared not in mimes:
        raise UploadError("Declared content type does not match the file extension.")
    return name, data


def scan(data):
    """Malware scan. Uses ClamAV if installed; otherwise a built-in fallback
    (EICAR test signature + executable headers). Raises UploadError when blocked."""
    exe = shutil.which("clamdscan") or shutil.which("clamscan")
    if exe:
        try:
            p = subprocess.run([exe, "--no-summary", "-"], input=data, capture_output=True, timeout=60)
            if p.returncode == 1:
                raise UploadError("Malware detected. The upload was rejected.")
            if p.returncode == 0:
                return "clamav"
        except subprocess.TimeoutExpired:
            raise UploadError("The malware scan timed out. The upload was rejected.")
    if EICAR in data or data[:2] == b"MZ" or data[:4] == b"\x7fELF":
        raise UploadError("Malware detected. The upload was rejected.")
    return "builtin"


class Vault:
    def __init__(self, data_dir):
        self.dir = os.path.join(data_dir, "vault")
        os.makedirs(self.dir, exist_ok=True)
        env = os.environ.get("SECUREDOCS_MASTER_KEY")
        if env:
            self.kek = base64.b64decode(env)
        else:
            path = os.path.join(data_dir, "master.key")
            if not os.path.exists(path):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(AESGCM.generate_key(256))
            with open(path, "rb") as f:
                self.kek = f.read()
        if len(self.kek) != 32:
            raise RuntimeError("Master key must be exactly 32 bytes.")

    @staticmethod
    def _aad(doc_id, version_no):
        return ("doc:%d:v:%d" % (doc_id, version_no)).encode()

    def seal(self, data, doc_id, version_no):
        aad = self._aad(doc_id, version_no)
        dek, nonce = AESGCM.generate_key(256), os.urandom(12)
        blob = nonce + AESGCM(dek).encrypt(nonce, data, aad)
        wn = os.urandom(12)
        wrapped = wn + AESGCM(self.kek).encrypt(wn, dek, b"dek:" + aad)
        stored = uuid.uuid4().hex
        fd = os.open(os.path.join(self.dir, stored), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        return stored, wrapped, hashlib.sha256(data).hexdigest()

    def open(self, stored, wrapped, doc_id, version_no, sha256):
        if not re.fullmatch(r"[0-9a-f]{32}", stored):
            raise IntegrityError("bad storage id")
        aad = self._aad(doc_id, version_no)
        try:
            dek = AESGCM(self.kek).decrypt(wrapped[:12], wrapped[12:], b"dek:" + aad)
            with open(os.path.join(self.dir, stored), "rb") as f:
                blob = f.read()
            data = AESGCM(dek).decrypt(blob[:12], blob[12:], aad)
        except (InvalidTag, FileNotFoundError, ValueError):
            raise IntegrityError("authentication failed")
        if hashlib.sha256(data).hexdigest() != sha256:
            raise IntegrityError("digest mismatch")
        return data

    def destroy(self, stored):
        if re.fullmatch(r"[0-9a-f]{32}", stored):
            try:
                os.remove(os.path.join(self.dir, stored))
            except FileNotFoundError:
                pass

    def wrap_secret(self, secret: str) -> bytes:
        n = os.urandom(12)
        return n + AESGCM(self.kek).encrypt(n, secret.encode(), b"totp")

    def unwrap_secret(self, blob: bytes) -> str:
        return AESGCM(self.kek).decrypt(blob[:12], blob[12:], b"totp").decode()
