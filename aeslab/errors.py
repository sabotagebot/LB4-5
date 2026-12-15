"""Класи помилок з кодами, які потрапляють у журнал."""


class AesLabError(Exception):
    code = "E_GENERIC"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class BadContainer(AesLabError):
    code = "E_BAD_CONTAINER"      # не той формат, пошкоджений заголовок


class TruncatedFile(AesLabError):
    code = "E_TRUNCATED"          # файл коротший, ніж має бути


class AuthTagError(AesLabError):
    code = "E_AUTH_TAG"           # GCM: тег автентифікації не збігся


class HmacError(AesLabError):
    code = "E_HMAC"               # CBC/CTR: HMAC не збігся


class PaddingErrorX(AesLabError):
    code = "E_PADDING"


class WrongPassword(AesLabError):
    code = "E_WRONG_PASSWORD"     # не вдалося розгорнути ключ даних

    def __init__(self, message: str, key_id: str = None):
        super().__init__(message)
        self.key_id = key_id


class KeyNotFound(AesLabError):
    code = "E_KEY_NOT_FOUND"


class KeyRetired(AesLabError):
    code = "E_KEY_RETIRED"        # ключ виведено з обігу або вичерпано ліміт


class BadParameter(AesLabError):
    code = "E_BAD_PARAM"


class NonceReuse(AesLabError):
    code = "E_NONCE_REUSE"
