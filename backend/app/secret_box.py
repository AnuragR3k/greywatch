"""At-rest encryption for secrets Greywatch must be able to read back.

Webhook signing secrets cannot be hashed (Greywatch needs the plaintext to
compute the HMAC), so they are encrypted with AES-256-GCM before they reach
SQLite. A copied database file or a leaked backup therefore does not leak the
secrets on its own.

Key sources, in order:

1. ``GREYWATCH_SECRET_KEY`` -- 32 random bytes, URL-safe base64 encoded
   (``python -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"``).
2. ``GREYWATCH_SECRET_KEY_FILE`` -- a file holding that value.
3. ``<database directory>/greywatch-secret.key`` -- created on first use with
   mode 0600 when neither of the above is set.

Keep the key with your backups but *not* inside the same archive as the
database; without it, stored webhook secrets cannot be recovered and must be
re-entered.

Stored format: ``gwenc:v1:<base64url(nonce || ciphertext+tag)>``. Values without
the prefix are legacy plaintext and are returned unchanged, so existing
databases keep working; they are encrypted the next time they are written (see
:func:`notify.encrypt_legacy_secrets`).
"""

from __future__ import annotations

import base64
import os
import secrets
import threading
from pathlib import Path

PREFIX = "gwenc:v1:"
KEY_FILENAME = "greywatch-secret.key"
_AAD = b"greywatch:webhook-secret:v1"
_lock = threading.Lock()


class SecretBoxError(RuntimeError):
    """The key is unusable or a stored value cannot be decrypted."""


def _decode_key(raw: str, source: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(raw.strip() + "=" * (-len(raw.strip()) % 4))
    except (ValueError, TypeError) as exc:
        raise SecretBoxError(f"{source} is not valid base64") from exc
    if len(key) != 32:
        raise SecretBoxError(f"{source} must decode to exactly 32 bytes")
    return key


def _default_key_path() -> Path:
    from .notify import _db_path  # local import: notify imports this module

    return _db_path().resolve().parent / KEY_FILENAME


def _load_or_create_key_file(path: Path) -> bytes:
    with _lock:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            encoded = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, (encoded + "\n").encode("ascii"))
            finally:
                os.close(fd)
        return _decode_key(path.read_text(encoding="ascii"), str(path))


def load_key() -> bytes:
    env_key = os.environ.get("GREYWATCH_SECRET_KEY", "").strip()
    if env_key:
        return _decode_key(env_key, "GREYWATCH_SECRET_KEY")
    key_file = os.environ.get("GREYWATCH_SECRET_KEY_FILE", "").strip()
    if key_file:
        path = Path(key_file)
        if not path.is_file():
            raise SecretBoxError(f"GREYWATCH_SECRET_KEY_FILE {path} does not exist")
        return _decode_key(path.read_text(encoding="ascii"), str(path))
    return _load_or_create_key_file(_default_key_path())


def is_encrypted(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def encrypt(plaintext: str | None) -> str | None:
    """Encrypt ``plaintext``; ``None`` and ``""`` pass through as ``None``."""
    if not plaintext:
        return None
    if is_encrypted(plaintext):
        return plaintext
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = secrets.token_bytes(12)
    sealed = AESGCM(load_key()).encrypt(nonce, plaintext.encode("utf-8"), _AAD)
    return PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def decrypt(stored: str | None) -> str | None:
    """Return the plaintext for a stored value (legacy plaintext passes through)."""
    if not stored:
        return None
    if not is_encrypted(stored):
        return stored
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        blob = base64.urlsafe_b64decode(stored[len(PREFIX):])
        nonce, sealed = blob[:12], blob[12:]
        return AESGCM(load_key()).decrypt(nonce, sealed, _AAD).decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise SecretBoxError(
            "stored webhook secret cannot be decrypted with the configured key"
        ) from exc
