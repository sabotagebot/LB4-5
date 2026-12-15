"""Сховище ключів за схемою «конвертного» шифрування (envelope encryption).

Пароль користувача -> PBKDF2-HMAC-SHA256 (+ випадковий salt) -> KEK (ключ шифрування ключів).
Ключ даних (DEK) генерується випадково через os.urandom і зберігається лише в
зашифрованому вигляді (AES-256-GCM під KEK). З DEK через HKDF-SHA256 виводяться
окремі підключі для шифрування і для HMAC, щоб один і той самий матеріал не
використовувався для двох різних задач.

Життєвий цикл ключа: active -> decrypt-only (після ротації або вичерпання ліміту) -> retired.
"""
import hashlib
import hmac
import json
import os
import tempfile
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import config
from .errors import BadParameter, KeyNotFound, KeyRetired, NonceReuse, WrongPassword
from .logsetup import log_event


def derive_kek(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def hkdf(dek: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(dek)


class DataKey:
    """Розгорнутий ключ даних у пам'яті. Повертає підключі для конкретного режиму."""

    def __init__(self, meta: dict, dek: bytes):
        self.meta = meta
        self._dek = dek

    @property
    def key_id(self) -> str:
        return self.meta["key_id"]

    @property
    def bits(self) -> int:
        return self.meta["key_bits"]

    def enc_key(self, mode: str) -> bytes:
        return hkdf(self._dek, b"aeslab/v2/enc/" + mode.encode(), self.bits // 8)

    def mac_key(self, mode: str) -> bytes:
        return hkdf(self._dek, b"aeslab/v2/mac/" + mode.encode(), config.MAC_KEY_BYTES)


class KeyStore:
    def __init__(self, path: str = None):
        self.path = path or config.KEYSTORE_PATH
        self.db = {"version": 2, "keys": []}
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                self.db = json.load(f)

    # ---------- збереження ----------
    def save(self):
        """Атомарний запис: спочатку у тимчасовий файл, потім заміна."""
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".keystore-", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)   # на Windows не діє, але не заважає
        except OSError:
            pass
        os.replace(tmp, self.path)

    # ---------- пошук ----------
    def list_keys(self):
        return self.db["keys"]

    def _by_label(self, label: str, active_only: bool = False):
        keys = [k for k in self.db["keys"] if k["label"] == label]
        if active_only:
            keys = [k for k in keys if k["status"] == "active"]
        if not keys:
            raise KeyNotFound(f"ключ з міткою '{label}' не знайдено" + (" серед активних" if active_only else ""))
        return max(keys, key=lambda k: k["version"])

    def _by_id(self, key_id: str):
        for k in self.db["keys"]:
            if k["key_id"] == key_id:
                return k
        raise KeyNotFound(f"ключ з id {key_id} не знайдено")

    # ---------- створення і ротація ----------
    def new_key(self, label: str, password: str, key_bits: int = config.DEFAULT_KEY_BITS,
                iterations: int = config.PBKDF2_ITERATIONS, version: int = 1) -> dict:
        if key_bits not in config.ALLOWED_KEY_BITS:
            raise BadParameter(f"довжина ключа має бути одна з {config.ALLOWED_KEY_BITS}")
        if len(password) < 12:
            raise BadParameter("пароль має містити щонайменше 12 символів")
        if version == 1 and any(k["label"] == label for k in self.db["keys"]):
            raise BadParameter(f"мітка '{label}' уже існує; для нової версії використайте key rotate")

        dek = os.urandom(32)                       # матеріал ключа даних з CSPRNG ОС
        fingerprint = hmac.new(dek, b"aeslab/fingerprint", hashlib.sha256).hexdigest()[:16]
        if any(k.get("fingerprint") == fingerprint for k in self.db["keys"]):
            raise BadParameter("збіг матеріалу ключа (повторне використання заборонено)")

        salt = os.urandom(config.SALT_BYTES)
        kek = derive_kek(password, salt, iterations)
        key_id = uuid.uuid4().hex[:16]
        wrap_nonce = os.urandom(12)
        aad = f"{key_id}|{label}|{version}".encode()
        wrapped = AESGCM(kek).encrypt(wrap_nonce, dek, aad)

        meta = {
            "key_id": key_id, "label": label, "version": version, "status": "active",
            "key_bits": key_bits, "kdf": "PBKDF2-HMAC-SHA256", "iterations": iterations,
            "salt": salt.hex(), "wrap": "AES-256-GCM", "wrap_nonce": wrap_nonce.hex(),
            "wrapped_key": wrapped.hex(), "fingerprint": fingerprint,
            "created_at": int(time.time()), "uses": 0, "max_uses": config.MAX_USES_PER_KEY,
            "nonces": [],
        }
        self.db["keys"].append(meta)
        self.save()
        log_event("key_new", key_id=key_id, label=label, version=version, key_bits=key_bits)
        return meta

    def rotate(self, label: str, password: str, key_bits: int = None) -> dict:
        old = self._by_label(label)
        old_bits = old["key_bits"]
        self.unwrap(old, password)                 # перевірка, що пароль правильний
        for k in self.db["keys"]:
            if k["label"] == label and k["status"] == "active":
                k["status"] = "decrypt-only"
        new = self.new_key(label, password, key_bits or old_bits, version=old["version"] + 1)
        log_event("key_rotate", label=label, old_key_id=old["key_id"], new_key_id=new["key_id"])
        return new

    def retire(self, key_id: str):
        meta = self._by_id(key_id)
        meta["status"] = "retired"
        self.save()
        log_event("key_retire", key_id=key_id)

    def change_password(self, label: str, old_password: str, new_password: str):
        """Перешифровує лише обгортку ключа; зашифровані файли переробляти не треба."""
        if len(new_password) < 12:
            raise BadParameter("пароль має містити щонайменше 12 символів")
        for meta in [k for k in self.db["keys"] if k["label"] == label]:
            dek = self.unwrap(meta, old_password)._dek
            salt = os.urandom(config.SALT_BYTES)
            kek = derive_kek(new_password, salt, meta["iterations"])
            nonce = os.urandom(12)
            aad = f"{meta['key_id']}|{meta['label']}|{meta['version']}".encode()
            meta.update(salt=salt.hex(), wrap_nonce=nonce.hex(),
                        wrapped_key=AESGCM(kek).encrypt(nonce, dek, aad).hex())
        self.save()
        log_event("key_password_change", label=label)

    # ---------- використання ----------
    def unwrap(self, meta: dict, password: str) -> DataKey:
        kek = derive_kek(password, bytes.fromhex(meta["salt"]), meta["iterations"])
        aad = f"{meta['key_id']}|{meta['label']}|{meta['version']}".encode()
        try:
            dek = AESGCM(kek).decrypt(bytes.fromhex(meta["wrap_nonce"]), bytes.fromhex(meta["wrapped_key"]), aad)
        except InvalidTag:
            raise WrongPassword("неправильний пароль або пошкоджений запис ключа", meta["key_id"]) from None
        return DataKey(meta, dek)

    def key_for_encrypt(self, label: str, password: str) -> DataKey:
        meta = self._by_label(label, active_only=True)
        if meta["uses"] >= meta["max_uses"]:
            meta["status"] = "decrypt-only"
            self.save()
            raise KeyRetired("вичерпано ліміт використань ключа, виконайте key rotate")
        return self.unwrap(meta, password)

    def key_for_decrypt(self, key_id: str, password: str) -> DataKey:
        meta = self._by_id(key_id)
        if meta["status"] == "retired":
            raise KeyRetired(f"ключ {key_id} виведено з обігу")
        return self.unwrap(meta, password)

    def register_use(self, key_id: str, nonce: bytes):
        """Збільшує лічильник і перевіряє, що такий nonce з цим ключем ще не траплявся."""
        meta = self._by_id(key_id)
        fp = hashlib.sha256(nonce).hexdigest()[:16]
        if fp in meta["nonces"]:
            raise NonceReuse("повторний nonce/IV для цього ключа")
        meta["nonces"].append(fp)
        if len(meta["nonces"]) > config.NONCE_REGISTRY_LIMIT:
            meta["nonces"] = meta["nonces"][-config.NONCE_REGISTRY_LIMIT:]
        meta["uses"] += 1
        self.save()

    def nonce_seen(self, key_id: str, nonce: bytes) -> bool:
        fp = hashlib.sha256(nonce).hexdigest()[:16]
        return fp in self._by_id(key_id)["nonces"]
