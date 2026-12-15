"""Імітація підміни зашифрованого файлу та його тегу.

Частина 1: для кожного режиму (GCM, CBC+HMAC, CTR+HMAC) файл шифрується, після чого
застосовуються шість видів втручання, і перевіряється, чи помітить це розшифрування.
Частина 2: показує, чому CBC без перевірки цілісності небезпечний (бітова підміна через IV).

    AESLAB_PASSWORD=... python tamper_demo.py --label demo
"""
import argparse
import getpass
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aeslab.engine import Params, read_header
from aeslab.errors import AesLabError
from aeslab.service import AesService

WORK = "outputs/tamper"


def body_bounds(path):
    with open(path, "rb") as f:
        hdr, raw = read_header(f)
    total = os.path.getsize(path)
    return len(raw), total - hdr["tag_len"], raw


def mutate(path, kind):
    data = bytearray(open(path, "rb").read())
    start, tag_at, raw = body_bounds(path)
    if kind == "заголовок (змінено IV)":
        i = raw.index(b'"iv":"') + 6
        data[i] = ord("0") if data[i] != ord("0") else ord("1")
    elif kind == "шифротекст (1 біт)":
        data[start + (tag_at - start) // 2] ^= 0x01
    elif kind == "тег / HMAC (1 біт)":
        data[-1] ^= 0x01
    elif kind == "обрізано 1 байт":
        data = data[:-1]
    elif kind == "дописано 1 байт":
        data += b"\x00"
    out = os.path.join(WORK, os.path.basename(path) + ".bad")
    with open(out, "wb") as f:
        f.write(data)
    return out


KINDS = ["заголовок (змінено IV)", "шифротекст (1 біт)", "тег / HMAC (1 біт)",
         "обрізано 1 байт", "дописано 1 байт", "неправильний AAD"]


def part1(svc, label, password):
    os.makedirs(WORK, exist_ok=True)
    src = os.path.join(WORK, "invoice.txt")
    with open(src, "w", encoding="utf-8") as f:
        f.write("Рахунок № 2026-117. Сума до сплати: 0100 грн. Отримувач: ТОВ «Приклад», IBAN UA00...\n" * 40)
    result = {}
    for mode in ("gcm", "cbc", "ctr"):
        enc = os.path.join(WORK, f"invoice.{mode}")
        svc.encrypt(label, password, src, enc, Params(mode=mode, aad="invoice-2026-117"))
        for kind in KINDS:
            if kind == "неправильний AAD":
                bad, p = enc, Params(aad="invoice-2026-118")
            else:
                bad, p = mutate(enc, kind), Params(aad="invoice-2026-117")
            try:
                svc.decrypt(password, bad, os.path.join(WORK, "out.txt"), p)
                result[(kind, mode)] = "НЕ ВИЯВЛЕНО"
            except AesLabError as e:
                result[(kind, mode)] = f"виявлено {e.code}"
    w = 26
    print(f"\n{'Втручання':<{w}}{'GCM':<22}{'CBC+HMAC':<22}{'CTR+HMAC':<22}")
    print("-" * (w + 66))
    for kind in KINDS:
        print(f"{kind:<{w}}" + "".join(f"{result[(kind, m)]:<22}" for m in ("gcm", "cbc", "ctr")))
    leaked = os.path.exists(os.path.join(WORK, "out.txt"))
    print(f"\nФайл з відкритим текстом після невдалих спроб створено: {'ТАК' if leaked else 'ні'}")
    return result


def part2():
    print("\n=== CBC без HMAC: бітова підміна через IV ===")
    key, iv = os.urandom(32), os.urandom(16)
    msg = b"PAY:0100UAH;TO=UA12;REF=2026-117"
    p = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(p.update(msg) + p.finalize()) + enc.finalize()
    # Атакувальник знає формат повідомлення, але не знає ключа.
    # P1 = D(C1) XOR IV, тому зміна байта IV змінює той самий байт P1.
    forged_iv = bytearray(iv)
    forged_iv[4] ^= ord("0") ^ ord("9")          # '0100' -> '9100'
    dec = Cipher(algorithms.AES(key), modes.CBC(bytes(forged_iv))).decryptor()
    u = padding.PKCS7(128).unpadder()
    out = u.update(dec.update(ct) + dec.finalize()) + u.finalize()
    print(f"оригінал:      {msg.decode()}")
    print(f"після підміни: {out.decode()}")
    print("Розшифрування пройшло без помилок - без MAC отримувач не дізнається про зміну.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="demo")
    a = ap.parse_args()
    password = os.environ.get("AESLAB_PASSWORD") or getpass.getpass("Пароль: ")
    part1(AesService(), a.label, password)
    part2()


if __name__ == "__main__":
    main()
