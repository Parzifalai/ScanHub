"""Каких библиотек не хватает программе, чтобы она вообще запустилась. Читаем список импорта из самого файла, ничего не запуская.
Нужно Mirage и Sandbox: если рядом нет steam_api.dll, программа не откроется ни там, ни на этом компьютере, и это надо сказать прямо."""
import os
import re
import struct

ELSEWHERE = re.compile(r"(?i)^(?:api-ms-|ext-ms-|(?:msvc[rpm]|mfc|atl|vcomp)(?:m|)(?:70|71|80|90)|comctl32|gdiplus)")      # живут не файлом рядом, а в самой Windows (WinSxS)
MOST = 512


def imports(path):
    """Библиотеки, без которых Windows не начнёт запуск. → (имена, 32 или 64). Непонятный файл — ([], 0)"""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            def at(off, n):
                if off < 0 or off >= size:
                    return b""
                f.seek(off)
                return f.read(n)
            head = at(0, 64)
            if head[:2] != b"MZ":
                return [], 0
            pe = struct.unpack_from("<I", head, 0x3C)[0]
            h = at(pe, 24)
            if h[:4] != b"PE\0\0":
                return [], 0
            count, opt = struct.unpack_from("<H", h, 6)[0], struct.unpack_from("<H", h, 20)[0]
            o = at(pe + 24, opt)
            wide = struct.unpack_from("<H", o, 0)[0] == 0x20B
            rva = struct.unpack_from("<I", o, (112 if wide else 96) + 8)[0]
            table = at(pe + 24 + opt, 40 * min(count, 96))
            parts = [struct.unpack_from("<IIII", table, i + 8) for i in range(0, len(table) - 39, 40)]

            def where(r):
                for vs, va, rs, raw in parts:
                    if va <= r < va + max(vs, rs):
                        return raw + r - va
                return -1
            out, p = [], where(rva) if rva else -1
            while p >= 0 and len(out) < MOST:
                row = at(p, 20)
                if len(row) < 20 or not any(row):
                    break
                name = at(where(struct.unpack_from("<I", row, 12)[0]), 260).split(b"\0")[0].decode("latin-1")
                if not re.fullmatch(r"[\w.+\- ]{1,200}", name):
                    break
                out.append(name)
                p += 20
            return list(dict.fromkeys(out)), 64 if wide else 32
    except (OSError, struct.error, IndexError):
        return [], 0


def missing(path):
    """Библиотеки, которых нет ни рядом с программой, ни в этой Windows."""
    names, bits = imports(path)
    if not names:
        return []
    root, d = os.environ.get("SystemRoot", r"C:\Windows"), os.path.dirname(os.path.abspath(path))
    system = os.path.join(root, "SysWOW64" if bits == 32 and os.path.isdir(os.path.join(root, "SysWOW64")) else "System32")
    places = [d, system, root] + [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    lost = [n for n in names if not ELSEWHERE.match(n) and not any(os.path.isfile(os.path.join(p, n)) for p in places)]
    if lost:                                                # собственная сборка программы может лежать в подпапке: такую не считаем потерянной
        try:
            for e in [e for e in os.scandir(d) if e.is_dir()][:300]:
                lost = [n for n in lost if not os.path.isfile(os.path.join(e.path, n))]
        except OSError:
            pass
    return lost


def explain(lost):
    return (f"Не хватает библиотек: {', '.join(lost[:6])}. Их нет ни рядом с программой, ни в Windows. "
            "Без них программа не запустится нигде, и на этом компьютере тоже. Обычно файл пропал из папки или его убрал антивирус.")
