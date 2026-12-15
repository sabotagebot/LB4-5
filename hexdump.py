"""Простий шістнадцятковий перегляд файлу (аналог xxd для Windows без додаткових програм).

    python hexdump.py outputs/sample.gcm [кількість_байт]
"""
import sys

path = sys.argv[1]
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 160
data = open(path, "rb").read(limit)
for i in range(0, len(data), 16):
    row = data[i:i + 16]
    hexpart = " ".join(f"{b:02x}" for b in row).ljust(48)
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
    print(f"{i:08x}  {hexpart}  {text}")
