"""Hide and reveal short messages with AES-256-GCM.

The key is made from the passphrase with PBKDF2-HMAC-SHA256 and a random salt.
Output layout (base64url): salt(16) + nonce(12) + ciphertext+tag.
"""
import base64
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000


def _key(passphrase, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(passphrase.encode("utf-8"))


def hide(message, passphrase):
    salt, nonce = os.urandom(16), os.urandom(12)
    data = AESGCM(_key(passphrase, salt)).encrypt(nonce, message.encode("utf-8"), None)
    return base64.urlsafe_b64encode(salt + nonce + data).decode("ascii")


def reveal(token, passphrase):
    try:
        raw = base64.urlsafe_b64decode(token.strip().encode("ascii"))
        salt, nonce, data = raw[:16], raw[16:28], raw[28:]
        return AESGCM(_key(passphrase, salt)).decrypt(nonce, data, None).decode("utf-8")
    except (InvalidTag, ValueError, UnicodeError):
        raise ValueError("Wrong passphrase or damaged text.")
