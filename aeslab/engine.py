"""Потокове шифрування файлів AES у режимах GCM, CBC+HMAC і CTR+HMAC.

Формат контейнера (версія 2):
    MAGIC "ALAB" (4) | версія (1) | довжина заголовка (2, big-endian) | заголовок JSON | шифротекст | тег
    GCM:      тег 16 байт; заголовок цілком подається як AAD, тому будь-яка його зміна виявляється.
    CBC/CTR:  HMAC-SHA256 (32 байти) від заголовка і шифротексту (схема Encrypt-then-MAC).
"""
import hmac
import json
import os
import struct
import tempfile
import time
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as chmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import config
from .errors import AuthTagError, BadContainer, BadParameter, HmacError, PaddingErrorX, TruncatedFile


@dataclass
class Params:
    mode: str = config.DEFAULT_MODE
    gcm_nonce_bytes: int = config.GCM_NONCE_BYTES
    padding: str = config.DEFAULT_PADDING
    chunk_size: int = config.CHUNK_SIZE
    aad: str = ""

    def validate(self):
        if self.mode not in config.MODES:
            raise BadParameter(f"режим має бути одним з {config.MODES}")
        if self.gcm_nonce_bytes not in config.GCM_ALLOWED_NONCE:
            raise BadParameter(f"довжина nonce GCM: {config.GCM_ALLOWED_NONCE}")
        if self.padding not in config.CBC_PADDINGS:
            raise BadParameter(f"доповнення: {config.CBC_PADDINGS}")
        if self.chunk_size < 4096 or self.chunk_size % config.AES_BLOCK_BYTES:
            raise BadParameter("розмір порції має бути >= 4096 і кратний 16")
        return self

    def describe(self) -> dict:
        d = asdict(self)
        d["aes_block_bits"] = config.AES_BLOCK_BYTES * 8
        if self.mode == "gcm":
            d["iv_bytes"] = self.gcm_nonce_bytes
        else:
            d["iv_bytes"] = 16
        return d


TAG_LEN = {"gcm": config.GCM_TAG_BYTES, "cbc": 32, "ctr": 32}
ALG = {"gcm": "AES-{b}-GCM", "cbc": "AES-{b}-CBC+HMAC-SHA256", "ctr": "AES-{b}-CTR+HMAC-SHA256"}


def _header_bytes(h: dict) -> bytes:
    blob = json.dumps(h, separators=(",", ":"), sort_keys=True).encode()
    if len(blob) > 65535:
        raise BadParameter("заголовок завеликий")
    return config.MAGIC + bytes([config.FORMAT_VERSION]) + struct.pack(">H", len(blob)) + blob


def read_header(fp):
    """Повертає (dict заголовка, сирі байти заголовка). Позиція файлу - початок шифротексту."""
    head = fp.read(7)
    if len(head) < 7 or head[:4] != config.MAGIC:
        raise BadContainer("файл не є контейнером AES-Lab (немає сигнатури ALAB)")
    if head[4] != config.FORMAT_VERSION:
        raise BadContainer(f"непідтримувана версія формату: {head[4]}")
    (n,) = struct.unpack(">H", head[5:7])
    blob = fp.read(n)
    if len(blob) != n:
        raise TruncatedFile("заголовок обрізано")
    try:
        hdr = json.loads(blob.decode())
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BadContainer("заголовок пошкоджено") from None
    if hdr.get("mode") not in config.MODES:
        raise BadContainer("невідомий режим у заголовку")
    return hdr, head + blob


def _cipher(mode: str, key: bytes, iv: bytes, tag: bytes = None):
    if mode == "gcm":
        return Cipher(algorithms.AES(key), modes.GCM(iv, tag, min_tag_length=16) if tag else modes.GCM(iv))
    if mode == "cbc":
        return Cipher(algorithms.AES(key), modes.CBC(iv))
    return Cipher(algorithms.AES(key), modes.CTR(iv))


def _padder(name: str):
    return (padding.PKCS7 if name == "pkcs7" else padding.ANSIX923)(128)


def encrypt_file(src: str, dst: str, dk, params: Params) -> dict:
    """dk - об'єкт DataKey. Повертає службову інформацію (nonce, розміри, час)."""
    params.validate()
    mode = params.mode
    iv = os.urandom(params.gcm_nonce_bytes if mode == "gcm" else 16)
    hdr = {
        "mode": mode, "alg": ALG[mode].format(b=dk.bits), "key_id": dk.key_id, "key_bits": dk.bits,
        "iv": iv.hex(), "tag_len": TAG_LEN[mode], "aad": bool(params.aad), "ts": int(time.time()),
    }
    if mode == "cbc":
        hdr["padding"] = params.padding
    header = _header_bytes(hdr)
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    enc = _cipher(mode, dk.enc_key(mode), iv).encryptor()
    mac = None
    if mode == "gcm":
        enc.authenticate_additional_data(header + params.aad.encode())
    else:
        mac = chmac.HMAC(dk.mac_key(mode), hashes.SHA256())
        mac.update(header + params.aad.encode())
    padder = _padder(params.padding).padder() if mode == "cbc" else None

    t0 = time.perf_counter()
    size_in = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fo.write(header)
        while True:
            chunk = fi.read(params.chunk_size)
            if not chunk:
                break
            size_in += len(chunk)
            ct = enc.update(padder.update(chunk) if padder else chunk)
            if ct:
                fo.write(ct)
                if mac:
                    mac.update(ct)
        tail = enc.update(padder.finalize()) if padder else b""
        tail += enc.finalize()
        if tail:
            fo.write(tail)
            if mac:
                mac.update(tail)
        tag = enc.tag if mode == "gcm" else mac.finalize()
        fo.write(tag)
    return {"iv": iv, "bytes_in": size_in, "bytes_out": os.path.getsize(dst),
            "sec": time.perf_counter() - t0, "header": hdr}


def _iter_body(fp, body_len: int, chunk: int):
    left = body_len
    while left > 0:
        data = fp.read(min(chunk, left))
        if not data:
            raise TruncatedFile("файл обрізано")
        left -= len(data)
        yield data


def decrypt_file(src: str, dst: str, keyprovider, params: Params) -> dict:
    """keyprovider(key_id) -> DataKey. Відкритий текст з'являється в dst лише після успішної перевірки."""
    params.validate()
    total = os.path.getsize(src)
    with open(src, "rb") as fi:
        hdr, header = read_header(fi)
        mode, tag_len = hdr["mode"], int(hdr.get("tag_len", TAG_LEN[hdr["mode"]]))
        if tag_len != TAG_LEN[mode]:
            raise BadContainer("неочікувана довжина тегу в заголовку")
        body_len = total - len(header) - tag_len
        if body_len < 0:
            raise TruncatedFile("файл коротший за заголовок і тег")
        if mode == "cbc" and body_len % 16:
            raise TruncatedFile("довжина шифротексту CBC не кратна 16")
        start = fi.tell()
        fi.seek(start + body_len)
        tag = fi.read(tag_len)
        if len(tag) != tag_len:
            raise TruncatedFile("тег обрізано")
        dk = keyprovider(hdr["key_id"])
        t0 = time.perf_counter()          # час самої криптографії, без розгортання ключа
        iv = bytes.fromhex(hdr["iv"])
        aad = header + params.aad.encode()

        # Для CBC/CTR спочатку повністю перевіряємо HMAC (Encrypt-then-MAC):
        # жодних спроб розшифрування до перевірки, отже немає padding oracle.
        if mode != "gcm":
            mac = chmac.HMAC(dk.mac_key(mode), hashes.SHA256())
            mac.update(aad)
            fi.seek(start)
            for part in _iter_body(fi, body_len, params.chunk_size):
                mac.update(part)
            if not hmac.compare_digest(mac.finalize(), tag):
                raise HmacError("HMAC не збігся: файл змінено, ключ або AAD неправильні")

        dec = _cipher(mode, dk.enc_key(mode), iv, tag if mode == "gcm" else None).decryptor()
        if mode == "gcm":
            dec.authenticate_additional_data(aad)
        unpadder = _padder(hdr.get("padding", "pkcs7")).unpadder() if mode == "cbc" else None

        out_dir = os.path.dirname(os.path.abspath(dst))
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".dec-", dir=out_dir)
        try:
            with os.fdopen(fd, "wb") as fo:
                fi.seek(start)
                for part in _iter_body(fi, body_len, params.chunk_size):
                    pt = dec.update(part)
                    fo.write(unpadder.update(pt) if unpadder else pt)
                try:
                    last = dec.finalize()
                except InvalidTag:
                    raise AuthTagError("тег GCM не збігся: файл змінено, ключ або AAD неправильні") from None
                if unpadder:
                    try:
                        last = unpadder.update(last) + unpadder.finalize()
                    except ValueError:
                        raise PaddingErrorX("некоректне доповнення") from None
                fo.write(last)
            os.replace(tmp, dst)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
    return {"mode": mode, "key_id": hdr["key_id"], "bytes_in": total,
            "bytes_out": os.path.getsize(dst), "sec": time.perf_counter() - t0, "header": hdr}
