"""AES-Lab: консольний застосунок для шифрування файлів.

Приклади:
    python aes_cli.py key new --label default
    python aes_cli.py enc --in data/sample.txt --out outputs/sample.enc --mode gcm --label default
    python aes_cli.py dec --in outputs/sample.enc --out outputs/sample.dec
    python aes_cli.py bench --sizes 1KB 1MB 10MB --modes gcm cbc ctr --repeat 5 --label bench
    python aes_cli.py shell

Пароль запитується інтерактивно. Для скриптів його можна передати через змінну
середовища AESLAB_PASSWORD (параметр --password теж є, але пароль тоді лишається
в історії команд, тому програма попереджає про це).
"""
import argparse
import dataclasses
import getpass
import os
import shlex
import sys

from aeslab import config
from aeslab.bench import human, parse_size
from aeslab.bench import run as bench_run
from aeslab.bench import save as bench_save
from aeslab.engine import Params
from aeslab.errors import AesLabError
from aeslab.service import AesService


def get_password(args, confirm: bool = False) -> str:
    if getattr(args, "password", None):
        print("[!] Пароль у командному рядку видно в історії оболонки. Краще введіть його на запит.", file=sys.stderr)
        return args.password
    env = os.environ.get("AESLAB_PASSWORD")
    if env:
        return env
    pw = getpass.getpass("Пароль: ")
    if confirm and getpass.getpass("Повторіть пароль: ") != pw:
        raise SystemExit("Паролі не збігаються")
    return pw


def params_from(args) -> Params:
    return Params(mode=getattr(args, "mode", None) or config.DEFAULT_MODE,
                  gcm_nonce_bytes=getattr(args, "iv_bytes", None) or config.GCM_NONCE_BYTES,
                  padding=getattr(args, "padding", None) or config.DEFAULT_PADDING,
                  chunk_size=getattr(args, "chunk", None) or config.CHUNK_SIZE,
                  aad=getattr(args, "aad", None) or "").validate()


def print_keys(svc):
    print(f"{'KEY_ID':<17}{'МІТКА':<10}{'ВЕРС.':<6}{'БІТ':<5}{'СТАТУС':<14}{'ВИКОР.':<8}{'KDF'}")
    for k in svc.ks.list_keys():
        print(f"{k['key_id']:<17}{k['label']:<10}{k['version']:<6}{k['key_bits']:<5}{k['status']:<14}"
              f"{k['uses']:<8}{k['kdf']} x{k['iterations']}")


def cmd_key(args, svc):
    if args.action == "new":
        meta = svc.ks.new_key(args.label, get_password(args, confirm=True), args.bits)
        print(f"Створено ключ {meta['key_id']} (мітка {meta['label']}, AES-{meta['key_bits']}, "
              f"PBKDF2 x{meta['iterations']}, salt {meta['salt'][:8]}...)")
    elif args.action == "list":
        print_keys(svc)
    elif args.action == "rotate":
        meta = svc.ks.rotate(args.label, get_password(args), args.bits)
        print(f"Ротація: нова версія {meta['version']} ({meta['key_id']}); попередні версії - лише для розшифрування")
    elif args.action == "retire":
        svc.ks.retire(args.key_id)
        print(f"Ключ {args.key_id} виведено з обігу")
    elif args.action == "passwd":
        old = get_password(args)
        new = getpass.getpass("Новий пароль: ")
        svc.ks.change_password(args.label, old, new)
        print("Пароль змінено; зашифровані файли залишаються чинними")


def cmd_enc(args, svc):
    p = params_from(args)
    info = svc.encrypt(args.label, get_password(args), args.infile, args.outfile, p)
    h = info["header"]
    print(f"OK  {h['alg']}  key={h['key_id']}  iv={h['iv']}  "
          f"{human(info['bytes_in'])} -> {human(info['bytes_out'])}  {info['sec']*1000:.2f} мс")


def cmd_dec(args, svc):
    p = params_from(args)
    info = svc.decrypt(get_password(args), args.infile, args.outfile, p)
    print(f"OK  {info['header']['alg']}  key={info['key_id']}  {human(info['bytes_out'])}  {info['sec']*1000:.2f} мс")


def cmd_bench(args, svc):
    dk = svc.ks.key_for_encrypt(args.label, get_password(args))
    sizes = [parse_size(s) for s in args.sizes]
    print(f"Бенчмарк: розміри {[human(s) for s in sizes]}, режими {args.modes}, повторів {args.repeat}")
    rows = bench_run(dk, sizes, args.modes, args.repeat)
    bench_save(rows)
    print(f"{'Розмір':>8} {'Режим':>5} {'Шифр МБ/с':>10} {'Розш МБ/с':>10} {'CPU с':>8} {'Пам. КБ':>8} {'+Б':>4}")
    for r in rows:
        print(f"{human(r['size']):>8} {r['mode'].upper():>5} {r['enc_mbs']:>10.1f} {r['dec_mbs']:>10.1f} "
              f"{r['enc_cpu_s']:>8.4f} {r['peak_mem_kb']:>8.0f} {r['overhead_b']:>4}")
    print("Результати: outputs/bench.csv, outputs/bench.md, outputs/bench.png")


def cmd_params(args, svc):
    p = params_from(args)
    for k, v in p.describe().items():
        print(f"  {k:<16} {v}")


SHELL_HELP = """Команди:
  show                         поточні параметри
  mode gcm|cbc|ctr             змінити режим (без перезапуску)
  set iv 12|16                 довжина nonce для GCM
  set padding pkcs7|ansix923   доповнення для CBC
  set chunk <байт>             розмір порції потокової обробки
  set aad <текст>|-            додаткові автентифіковані дані (- щоб очистити)
  key <мітка>                  обрати ключ для шифрування
  keys                         список ключів
  enc <вхід> <вихід>           зашифрувати файл
  dec <вхід> <вихід>           розшифрувати файл
  help | quit"""


def repl(svc):
    print("AES-Lab shell. help - список команд")
    params = Params()
    echo = not sys.stdin.isatty()      # під час запуску зі сценарію показуємо введені команди
    label = input("Мітка ключа: ").strip() or "default"
    if echo:
        print(label)
    password = os.environ.get("AESLAB_PASSWORD") or getpass.getpass("Пароль: ")
    while True:
        try:
            line = input(f"[{params.mode}|{label}]> ").strip()
        except EOFError:
            break
        if echo:
            print(line)
        if not line:
            continue
        try:
            cmd, *rest = shlex.split(line)
            if cmd in ("quit", "exit"):
                break
            elif cmd == "help":
                print(SHELL_HELP)
            elif cmd == "show":
                for k, v in params.describe().items():
                    print(f"  {k:<16} {v}")
            elif cmd == "mode" and rest:
                params = dataclasses.replace(params, mode=rest[0]).validate()   # спершу перевірка, потім заміна
                print("режим ->", params.mode)
            elif cmd == "set" and len(rest) >= 2:
                what, val = rest[0], " ".join(rest[1:])
                field = {"iv": ("gcm_nonce_bytes", int), "padding": ("padding", str),
                         "chunk": ("chunk_size", int), "aad": ("aad", lambda v: "" if v == "-" else v)}.get(what)
                if not field:
                    print("невідомий параметр"); continue
                params = dataclasses.replace(params, **{field[0]: field[1](val)}).validate()
                print(f"{what} -> {val}")
            elif cmd == "key" and rest:
                label = rest[0]; print("ключ ->", label)
            elif cmd == "keys":
                print_keys(svc)
            elif cmd == "enc" and len(rest) == 2:
                info = svc.encrypt(label, password, rest[0], rest[1], params)
                print(f"OK {info['header']['alg']} iv={info['header']['iv']} {info['sec']*1000:.2f} мс")
            elif cmd == "dec" and len(rest) == 2:
                info = svc.decrypt(password, rest[0], rest[1], params)
                print(f"OK {info['header']['alg']} {info['sec']*1000:.2f} мс")
            else:
                print("невідома команда; help - довідка")
        except AesLabError as e:
            print(f"ПОМИЛКА [{e.code}] {e.message}")
        except (OSError, ValueError) as e:
            print(f"ПОМИЛКА {e}")
    svc.forget_keys()


def build_parser():
    p = argparse.ArgumentParser(prog="aes_cli.py", description="AES-Lab: шифрування файлів AES (GCM, CBC+HMAC, CTR+HMAC)")
    p.add_argument("--keystore", default=config.KEYSTORE_PATH)
    sp = p.add_subparsers(dest="cmd", required=True)

    pk = sp.add_parser("key", help="керування ключами")
    pks = pk.add_subparsers(dest="action", required=True)
    for name in ("new", "rotate"):
        x = pks.add_parser(name)
        x.add_argument("--label", required=True)
        x.add_argument("--bits", type=int, choices=config.ALLOWED_KEY_BITS,
                       default=config.DEFAULT_KEY_BITS if name == "new" else None)
        x.add_argument("--password")
    pks.add_parser("list")
    x = pks.add_parser("retire"); x.add_argument("--key-id", required=True)
    x = pks.add_parser("passwd"); x.add_argument("--label", required=True); x.add_argument("--password")

    def crypto_opts(x, need_label):
        x.add_argument("--in", dest="infile", required=True)
        x.add_argument("--out", dest="outfile", required=True)
        x.add_argument("--mode", choices=config.MODES)
        x.add_argument("--iv-bytes", type=int, choices=config.GCM_ALLOWED_NONCE)
        x.add_argument("--padding", choices=config.CBC_PADDINGS)
        x.add_argument("--chunk", type=int)
        x.add_argument("--aad")
        x.add_argument("--password")
        if need_label:
            x.add_argument("--label", required=True)

    crypto_opts(sp.add_parser("enc", help="зашифрувати файл"), True)
    crypto_opts(sp.add_parser("dec", help="розшифрувати файл (режим і ключ беруться із заголовка)"), False)

    pb = sp.add_parser("bench", help="вимірювання продуктивності")
    pb.add_argument("--sizes", nargs="+", default=["1KB", "64KB", "1MB", "10MB", "100MB"])
    pb.add_argument("--modes", nargs="+", choices=config.MODES, default=list(config.MODES))
    pb.add_argument("--repeat", type=int, default=5)
    pb.add_argument("--label", required=True)
    pb.add_argument("--password")

    pp = sp.add_parser("params", help="показати параметри шифрування")
    pp.add_argument("--mode", choices=config.MODES)
    pp.add_argument("--iv-bytes", type=int, choices=config.GCM_ALLOWED_NONCE)
    pp.add_argument("--padding", choices=config.CBC_PADDINGS)

    sp.add_parser("shell", help="інтерактивний режим зі зміною параметрів на льоту")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    svc = AesService(args.keystore)
    handlers = {"key": cmd_key, "enc": cmd_enc, "dec": cmd_dec, "bench": cmd_bench,
                "params": cmd_params, "shell": lambda a, s: repl(s)}
    try:
        handlers[args.cmd](args, svc)
    except AesLabError as e:
        if args.cmd == "key":
            from aeslab.logsetup import log_event
            log_event(f"key_{args.action}", ok=False, label=getattr(args, "label", None),
                      key_id=getattr(e, "key_id", None), error_code=e.code, error=e.message)
        print(f"ПОМИЛКА [{e.code}] {e.message}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"ПОМИЛКА [E_IO] файл не знайдено: {e.filename}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
