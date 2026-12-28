"""Собственный код программы на Electron одним небольшим архивом: для отправки в VirusTotal через медленный интернет.

У таких программ сам .exe — это браузер на 150–250 МБ, одинаковый почти у всех. Всё, что написал автор, лежит рядом: resources\\app.asar.
Ничего не запускаем и на диск не раскладываем: читаем куски и складываем в zip. Архив каждый раз одинаковый до байта,
поэтому второй раз тот же код уже находится в базе по отпечатку и не отправляется."""
import json
import os
import struct
import zipfile

SKIP = (".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".icns", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav",
        ".ogg", ".webm", ".md", ".ts", ".css", ".scss", ".flow")
KEYS = (".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks", ".keystore")      # чужим людям это видеть незачем
MOST = 400 << 20


def private(name):
    low = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return low.startswith((".env", "id_rsa", "id_ed25519", "credentials", "secrets")) or low == ".npmrc" or low.endswith(KEYS)


def find(exe):
    """Файл с кодом рядом с программой или None."""
    p = os.path.join(os.path.dirname(os.path.abspath(exe)), "resources", "app.asar")
    try:
        return p if exe.lower().endswith(".exe") and os.path.isfile(p) and 1024 < os.path.getsize(p) else None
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
            todo, rows = [("", json.loads(f.read(n)))], []
            while todo:
                at, d = todo.pop()
                for k, v in d.get("files", {}).items():
                    p = f"{at}/{k}" if at else str(k)
                    if "files" in v:
                        todo.append((p, v))
                    elif v.get("offset") is not None and not v.get("unpacked") and len(rows) < 100000:
                        rows.append((p, 8 + hlen + int(v["offset"]), int(v.get("size", 0))))
        except (ValueError, TypeError, AttributeError, RecursionError) as e:
            raise ValueError("файл с кодом повреждён") from e
        done, room = 0, MOST
        with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for p, at, n in sorted(rows, key=lambda r: ("node_modules/" in r[0], r[0])):      # свой код первым: если не влезет всё, он внутри
                if stopped():
                    raise InterruptedError
                if n <= 0 or at < 0 or at + n > size or p.lower().endswith(SKIP):
                    continue
                if n > room or private(p):
                    if kept is not None:
                        kept.append(p[:120])
                    continue
                room -= n
                f.seek(at)
                clean = "/".join(x for x in p.replace("\\", "/").split("/") if x not in ("", ".", ".."))
                if clean:
                    z.writestr(zipfile.ZipInfo(clean[:240], (1980, 1, 1, 0, 0, 0)), f.read(n), zipfile.ZIP_DEFLATED, 9)
                    done += 1
    if not done:
        raise ValueError("кода внутри нет")
    return done
