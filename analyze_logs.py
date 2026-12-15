"""Аналіз журналу logs/aeslab.jsonl.

Показує зведення подій, помилки за кодами, ключі з найбільшою кількістю невдач і
підозрілі серії (кілька невдалих спроб з тим самим ключем або файлом за короткий час).

    python analyze_logs.py                       # звіт у консоль і outputs/log_report.md
    python analyze_logs.py --window 60 --threshold 5
"""
import argparse
import json
import os
from collections import Counter, defaultdict
from datetime import datetime

from aeslab import config

HINTS = {
    "E_AUTH_TAG": "файл GCM змінено або неправильний AAD - можлива підміна",
    "E_HMAC": "файл CBC/CTR змінено або неправильний AAD - можлива підміна",
    "E_WRONG_PASSWORD": "неправильний пароль; серія таких подій - ознака підбору",
    "E_BAD_CONTAINER": "файл не є контейнером або пошкоджено заголовок",
    "E_TRUNCATED": "файл обрізано (збій копіювання або навмисне видалення частини)",
    "E_KEY_RETIRED": "спроба використати виведений з обігу ключ",
    "E_KEY_NOT_FOUND": "ключа немає в сховищі (інше сховище або видалений ключ)",
    "E_NONCE_REUSE": "повторний nonce - критична помилка, потрібна перевірка генератора",
    "E_BAD_PARAM": "некоректні параметри команди (наприклад, мітка ключа вже існує)",
}


def load(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                r["_t"] = datetime.fromisoformat(r["ts"])
                rows.append(r)
            except (json.JSONDecodeError, KeyError, ValueError):
                print(f"[!] рядок {n} пошкоджено - пропущено (сам цей факт варто перевірити)")
    return rows


def bursts(fails, key, window, threshold):
    groups = defaultdict(list)
    for r in fails:
        if r.get(key):
            groups[r[key]].append(r["_t"])
    found = []
    for obj, times in groups.items():
        times.sort()
        j = 0
        for i in range(len(times)):
            while (times[i] - times[j]).total_seconds() > window:
                j += 1
            if i - j + 1 >= threshold:
                found.append((obj, i - j + 1, times[j], times[i]))
                break
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=config.LOG_PATH)
    ap.add_argument("--window", type=int, default=60, help="вікно, секунд")
    ap.add_argument("--threshold", type=int, default=5, help="невдач у вікні для тривоги")
    a = ap.parse_args()
    rows = load(a.log)
    if not rows:
        print("журнал порожній")
        return
    out = [f"# Звіт за журналом {a.log}", "",
           f"Період: {rows[0]['ts']} - {rows[-1]['ts']}, записів: {len(rows)}", ""]

    ev = Counter((r["event"], r.get("ok", True)) for r in rows)
    out += ["## Події", "", "| Подія | Успішно | Невдало |", "|---|---:|---:|"]
    for e in sorted({k[0] for k in ev}):
        out.append(f"| {e} | {ev[(e, True)]} | {ev[(e, False)]} |")

    fails = [r for r in rows if not r.get("ok", True)]
    codes = Counter(r.get("error_code", "?") for r in fails)
    out += ["", "## Помилки за кодами", "", "| Код | Кількість | Що це означає |", "|---|---:|---|"]
    for c, n in codes.most_common():
        out.append(f"| {c} | {n} | {HINTS.get(c, '')} |")

    tamper = [r for r in fails if r.get("error_code") in ("E_AUTH_TAG", "E_HMAC", "E_TRUNCATED")]
    if tamper:
        out += ["", "## Файли з ознаками втручання", ""]
        for src, n in Counter(r.get("src") for r in tamper).most_common():
            out.append(f"- {src}: {n}")

    alerts = bursts([r for r in fails if r.get("error_code") == "E_WRONG_PASSWORD"], "key_id", a.window, a.threshold)
    alerts += bursts(tamper, "src", a.window, a.threshold)
    out += ["", f"## Тривоги (>= {a.threshold} невдач за {a.window} с)", ""]
    if alerts:
        for obj, n, t1, t2 in alerts:
            out.append(f"- **{obj}**: {n} невдач з {t1:%H:%M:%S} до {t2:%H:%M:%S}")
    else:
        out.append("- немає")

    text = "\n".join(out) + "\n"
    print(text)
    os.makedirs("outputs", exist_ok=True)
    with open("outputs/log_report.md", "w", encoding="utf-8") as f:
        f.write(text)
    print("Збережено: outputs/log_report.md")


if __name__ == "__main__":
    main()
