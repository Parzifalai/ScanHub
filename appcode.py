"""Собственный код программы на Electron одним небольшим архивом: для отправки в VirusTotal через медленный интернет.

У таких программ сам .exe — это браузер на 150–250 МБ, одинаковый почти у всех. Всё, что написал автор, лежит рядом: resources\\app.asar.
Ничего не запускаем и на диск не раскладываем: читаем куски и складываем в zip. Архив каждый раз одинаковый до байта,
поэтому второй раз тот же код уже находится в базе по отпечатку и не отправляется."""
import json
import mmap
import os
import struct
import zipfile

SKIP = (".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".icns", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav",
        ".ogg", ".webm", ".md", ".ts", ".css", ".scss", ".flow")
KEYS = (".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks", ".keystore", ".ppk", ".p8", ".ovpn")      # чужим людям это видеть незачем
MOST = 400 << 20


def private(name):
    *dirs, low = name.replace("\\", "/").lower().split("/")
    return (low.startswith((".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "secrets", "service-account", "service_account"))
            or low in (".npmrc", ".netrc", ".pypirc", "secret.json", "token.json", "tokens.json") or low.endswith(KEYS)
            or any(d in (".ssh", ".aws", "secrets", "credentials") for d in dirs) and "node_modules" not in dirs)


def electron(exe):
    """Правда ли это браузер Electron: вирус может положить рядом с собой чужой безобидный код, и проверили бы его."""
    try:
        with open(exe, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return m[:2] == b"MZ" and m.find(b"Electron/") > 0 and m.find(b"Chrome/") > 0 and m.find(b"app.asar") > 0
    except (OSError, ValueError):
        return False


def find(exe):
    """Файл с кодом рядом с программой или None."""
    p = os.path.join(os.path.dirname(os.path.abspath(exe)), "resources", "app.asar")
    try:
        return p if exe.lower().endswith(".exe") and os.path.isfile(p) and 1024 < os.path.getsize(p) and electron(exe) else None
    except OSError:
        return None


def pack(asar, dst, stopped=lambda: False, kept=None):
    """→ сколько файлов вошло; в kept — что не отправляем, хотя это не картинки: похожее на ключи и не поместившееся. Оглавлению не верим: размеры и места проверяем."""
    with open(asar, "rb") as f:
        size = f.seek(0, 2)
        f.seek(0)
        head = f.read(16)
        if len(head) < 16:
            raise ValueError("файл с кодом повреждён")
        _, hlen, _, n = struct.unpack("<4I", head)
        if not 2 <= n <= min(64 << 20, size) or 8 + hlen > size:
            raise ValueError("файл с кодом повреждён")
        try:
            todo, later, rows = [("", json.loads(f.read(n)))], [], []
            while todo or later:                           # чужие библиотеки — последними: их бывает столько, что свой код не поместился бы
                at, d = (todo or later).pop()
                for k, v in d.get("files", {}).items():
                    p = f"{at}/{k}" if at else str(k)
                    if isinstance(v.get("files"), dict):
                        (later if "node_modules" in p.split("/") else todo).append((p, v))
                    elif v.get("offset") is not None and v.get("unpacked") is not True and len(rows) < 100000:
                        rows.append((p, 8 + hlen + int(v["offset"]), int(v.get("size", 0))))
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError) as e:
            raise ValueError("файл с кодом повреждён") from e
        done, room, names = 0, min(MOST, size), set()      # больше, чем весит сам файл, честный код не займёт
        with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for p, at, n in sorted(rows, key=lambda r: ("node_modules/" in r[0], r[0])):      # свой код первым: если не влезет всё, он внутри
                if stopped():
                    raise InterruptedError
                if n <= 0 or at < 8 + hlen or at + n > size:
                    continue
                if p.lower().endswith(SKIP):
                    f.seek(at)
                    if f.read(4)[:2] not in (b"MZ", b"PK"):      # программа или архив под видом картинки — отправляем
                        continue
                if n > room or private(p):
                    if kept is not None:
                        kept.append("".join(c for c in p if c.isprintable())[-120:])
                    continue
                clean = "/".join(x for x in p.replace("\\", "/").split("/") if x not in ("", ".", ".."))
                clean = "".join(c if c.isprintable() else "_" for c in clean)[-200:]
                if not clean:
                    continue
                if clean.lower() in names:                     # два файла с одним именем: антивирус увидел бы только один
                    clean = f"{done}_{clean}"
                names.add(clean.lower())
                room -= n
                f.seek(at)
                z.writestr(zipfile.ZipInfo(clean, (1980, 1, 1, 0, 0, 0)), f.read(n), zipfile.ZIP_DEFLATED, 9)
                done += 1
    if not done:
        raise ValueError("кода внутри нет")
    return done
