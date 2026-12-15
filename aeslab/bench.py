"""Вимірювання швидкості, процесорного часу і пам'яті для різних режимів і розмірів файлів."""
import csv
import os
import statistics
import time
import tracemalloc

from .engine import Params, decrypt_file, encrypt_file


def parse_size(s: str) -> int:
    s = s.strip().lower()
    for suf, mul in (("gb", 1 << 30), ("mb", 1 << 20), ("kb", 1 << 10), ("b", 1)):
        if s.endswith(suf):
            return int(float(s[: -len(suf)]) * mul)
    return int(s)


def human(n: int) -> str:
    for suf, mul in (("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= mul:
            v = n / mul
            return f"{v:g} {suf}"
    return f"{n} B"


def _measure(fn):
    w0, c0 = time.perf_counter(), time.process_time()
    fn()
    return time.perf_counter() - w0, time.process_time() - c0


def _peak_mem(fn) -> int:
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak


def run(dk, sizes, modes, repeat: int, workdir: str = "outputs/bench"):
    os.makedirs(workdir, exist_ok=True)
    rows = []
    for size in sizes:
        src = os.path.join(workdir, f"plain_{size}.bin")
        if not os.path.exists(src) or os.path.getsize(src) != size:
            with open(src, "wb") as f:
                left = size
                while left:
                    n = min(left, 1 << 20)
                    f.write(os.urandom(n))
                    left -= n
        for mode in modes:
            p = Params(mode=mode)
            enc = os.path.join(workdir, f"c_{size}.{mode}")
            dec = os.path.join(workdir, f"d_{size}.{mode}")
            prov = lambda _kid: dk
            enc_w, enc_c, dec_w, dec_c = [], [], [], []
            for _ in range(repeat):
                w, c = _measure(lambda: encrypt_file(src, enc, dk, p)); enc_w.append(w); enc_c.append(c)
                w, c = _measure(lambda: decrypt_file(enc, dec, prov, p)); dec_w.append(w); dec_c.append(c)
            ok = open(src, "rb").read() == open(dec, "rb").read() if size <= (64 << 20) else True
            mem = _peak_mem(lambda: encrypt_file(src, enc, dk, p))
            overhead = os.path.getsize(enc) - size
            ew, dw = statistics.median(enc_w), statistics.median(dec_w)
            rows.append({
                "size": size, "mode": mode, "enc_s": ew, "dec_s": dw,
                "enc_mbs": size / ew / 1e6 if ew else 0, "dec_mbs": size / dw / 1e6 if dw else 0,
                "enc_cpu_s": statistics.median(enc_c), "dec_cpu_s": statistics.median(dec_c),
                "peak_mem_kb": mem / 1024, "overhead_b": overhead, "ok": ok,
            })
            for path in (enc, dec):
                os.remove(path)
    return rows


def save(rows, out_dir: str = "outputs"):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "bench.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    lines = ["| Розмір | Режим | Шифр., с | Розшифр., с | Шифр., МБ/с | Розшифр., МБ/с | CPU шифр., с | Пік пам'яті, КБ | Надлишок, Б | OK |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|:--:|"]
    for r in rows:
        lines.append(f"| {human(r['size'])} | {r['mode'].upper()} | {r['enc_s']:.4f} | {r['dec_s']:.4f} | "
                     f"{r['enc_mbs']:.1f} | {r['dec_mbs']:.1f} | {r['enc_cpu_s']:.4f} | {r['peak_mem_kb']:.0f} | "
                     f"{r['overhead_b']} | {'так' if r['ok'] else 'НІ'} |")
    with open(os.path.join(out_dir, "bench.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    try:
        _chart(rows, os.path.join(out_dir, "bench.png"))
    except ImportError:
        pass


def _chart(rows, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    sizes = sorted({r["size"] for r in rows})
    modes = sorted({r["mode"] for r in rows}, key=["gcm", "cbc", "ctr"].index)
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), dpi=150, sharey=True)
    for ax, key, title in ((axes[0], "enc_mbs", "Шифрування"), (axes[1], "dec_mbs", "Розшифрування")):
        for m in modes:
            ys = [next(r[key] for r in rows if r["size"] == s and r["mode"] == m) for s in sizes]
            ax.plot(range(len(sizes)), ys, marker="o", label=m.upper())
        ax.set_xticks(range(len(sizes)))
        ax.set_xticklabels([human(s) for s in sizes])
        ax.set_title(title)
        ax.set_xlabel("Розмір файлу")
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("Пропускна здатність, МБ/с")
    axes[1].legend()
    fig.tight_layout()
    fig.savefig(path)
