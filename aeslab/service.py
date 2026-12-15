"""Поєднує сховище ключів, криптомодуль і журнал. Цим шаром користуються CLI та оболонка."""
import os

from .engine import Params, decrypt_file, encrypt_file
from .errors import AesLabError
from .keystore import KeyStore
from .logsetup import log_event


class AesService:
    def __init__(self, keystore_path: str = None):
        self.ks = KeyStore(keystore_path)
        self._cache = {}          # key_id -> DataKey на час сеансу оболонки

    def encrypt(self, label: str, password: str, src: str, dst: str, params: Params) -> dict:
        try:
            dk = self.ks.key_for_encrypt(label, password)
            info = encrypt_file(src, dst, dk, params)
            if self.ks.nonce_seen(dk.key_id, info["iv"]):
                # ймовірність ~2^-96, але перевірка коштує копійки
                os.remove(dst)
                info = encrypt_file(src, dst, dk, params)
            self.ks.register_use(dk.key_id, info["iv"])
        except AesLabError as e:
            log_event("encrypt", ok=False, mode=params.mode, src=src, key_id=getattr(e, "key_id", None),
                      error_code=e.code, error=e.message)
            raise
        except OSError as e:
            log_event("encrypt", ok=False, mode=params.mode, src=src, error_code="E_IO", error=str(e))
            raise
        log_event("encrypt", mode=params.mode, alg=info["header"]["alg"], key_id=dk.key_id, src=src, dst=dst,
                  bytes=info["bytes_in"], sec=round(info["sec"], 4))
        return info

    def decrypt(self, password: str, src: str, dst: str, params: Params) -> dict:
        def provider(key_id):
            if key_id not in self._cache:
                self._cache[key_id] = self.ks.key_for_decrypt(key_id, password)
            return self._cache[key_id]
        try:
            info = decrypt_file(src, dst, provider, params)
        except AesLabError as e:
            log_event("decrypt", ok=False, src=src, key_id=getattr(e, "key_id", None),
                      error_code=e.code, error=e.message)
            raise
        except OSError as e:
            log_event("decrypt", ok=False, src=src, error_code="E_IO", error=str(e))
            raise
        log_event("decrypt", mode=info["mode"], key_id=info["key_id"], src=src, dst=dst,
                  bytes=info["bytes_out"], sec=round(info["sec"], 4))
        return info

    def forget_keys(self):
        self._cache.clear()
