"""Вскрывает архивы, образы, установщики, ярлыки и документы для «Полигона». Работает в той же клетке, что и эмулятор (polygon_box.py):
чужой архив разбирает процесс, который не может ничего испортить. Из найденного ничего не запускает.

Архивы читает библиотека самой Windows (archiveint.dll, на ней же работает tar.exe): ZIP, 7z, RAR, ISO, CAB, TAR.
"""
import ctypes as c
import json
import zlib
import marshal
import os
import re
import struct
import sys
import tempfile
import zipfile

PASS = ("infected", "1234", "12345", "123", "password", "virus", "malware", "123456", "2024", "2025", "2026")
RUN = (".lnk", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".exe", ".scr", ".com", ".msi")
PACK = (".apk", ".xapk", ".apks", ".apkm", ".zip", ".7z", ".rar", ".iso", ".img", ".cab", ".tar", ".tgz", ".gz")
DOCS = (".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".doc", ".xls", ".docx", ".rtf")
SIDE = (".dll", ".config", ".manifest", ".json")
MAX_ONE, MAX_ALL, MAX_ITEMS, MAX_KEEP = 300 << 20, 700 << 20, 20000, 300


class Out:
    def __init__(self, folder):
        self.dir, self.files, self.commands, self.notes, self.left, self.names = folder, [], [], [], MAX_ALL, set()
        self.apk = None

    def save(self, name, data):
        """Имя из архива — чужое: оставляем только последнюю часть и безопасные знаки."""
        n = re.sub(r"[^\w.\-+()\[\] ]", "_", name.replace("\\", "/").rsplit("/", 1)[-1]).strip(". ")[-120:] or "file"
        if re.match(r"(?:con|prn|aux|nul|com\d|lpt\d|conin\$|conout\$)(?:\.|$)", n, re.I):
            n = "_" + n                                    # такие имена Windows держит за устройства
        k, was = 1, n
        while n.lower() in self.names:
            n, k = f"{k}_{was}", k + 1
        if len(self.files) >= MAX_KEEP or len(data) > self.left:
            return self.note("many")
        self.names.add(n.lower())
        self.left -= len(data)
        try:
            with open(os.path.join(self.dir, n), "wb") as f:
                f.write(data)
            self.files.append(n)
        except OSError as e:
            self.note("av" if getattr(e, "winerror", 0) in (225, 226) else "broken")

    def index(self):
        with open(os.path.join(self.dir, "~index.json"), "w", encoding="utf-8") as f:
            json.dump({"files": self.files, "commands": self.commands[:50], "notes": self.notes, "apk": self.apk}, f)

    def note(self, code):
        if code not in self.notes:
            self.notes.append(code)


def wanted(name, head):
    low = name.lower()
    return low.endswith(RUN + PACK + DOCS + SIDE) or head[:2] == b"MZ" or head[:8] == b"\x4c\0\0\0\1\x14\2\0" or low.endswith("vbaproject.bin")


# ------------------------------------------------------------------ архивы

def archive(path, out, names=None):
    """names: настоящие имена файлов, если внутри они записаны служебными (так в MSI)."""
    la = c.CDLL(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "archiveint.dll"))
    P = c.c_void_p
    for f, res, args in (("archive_read_new", P, []), ("archive_read_open_filename_w", c.c_int, [P, c.c_wchar_p, c.c_size_t]),
                         ("archive_read_next_header", c.c_int, [P, c.POINTER(P)]), ("archive_entry_pathname_w", c.c_wchar_p, [P]),
                         ("archive_entry_pathname", c.c_char_p, [P]), ("archive_entry_filetype", c.c_ushort, [P]),
                         ("archive_entry_size", c.c_int64, [P]), ("archive_read_data", c.c_ssize_t, [P, P, c.c_size_t]),
                         ("archive_error_string", c.c_char_p, [P]), ("archive_read_add_passphrase", c.c_int, [P, c.c_char_p]),
                         ("archive_read_free", c.c_int, [P])):
        g = getattr(la, f)
        g.restype, g.argtypes = res, args
    a = P(la.archive_read_new())
    # перечисляем виды сами: среди «всех» есть mtree, а он умеет ссылаться на файлы самого ПК
    for f in ("format_zip", "format_7zip", "format_rar", "format_rar5", "format_iso9660", "format_cab", "format_tar",
              "filter_gzip", "filter_bzip2", "filter_xz", "filter_zstd"):
        try:
            g = getattr(la, "archive_read_support_" + f)
            g.argtypes = [P]
            g(a)
        except AttributeError:
            pass                                          # старая Windows 10 знает не всё
    for p in PASS:
        la.archive_read_add_passphrase(a, p.encode())
    buf, seen = c.create_string_buffer(1 << 20), 0
    try:
        if la.archive_read_open_filename_w(a, path, 1 << 16) < -20:
            return out.note("closed")
        while seen < MAX_ITEMS:
            e = P()
            r = la.archive_read_next_header(a, c.byref(e))
            if r == 1:
                break
            if r < -20:
                why = (la.archive_error_string(a) or b"").lower()
                out.note("password" if b"encrypt" in why or b"passphrase" in why else "closed" if not seen else "broken")
                break
            seen += 1
            name = la.archive_entry_pathname_w(e) or (la.archive_entry_pathname(e) or b"").decode("utf-8", "replace") or "file"
            name = (names or {}).get(name, name)
            if la.archive_entry_filetype(e) != 0x8000:
                continue
            if la.archive_entry_size(e) > MAX_ONE:
                out.note("many")
                continue
            got, size, bad = [], 0, False
            while size <= MAX_ONE:
                n = la.archive_read_data(a, buf, len(buf))
                if n <= 0:
                    bad = n < 0
                    break
                got.append(c.string_at(buf, n))
                size += n
                if len(got) == 1 and not wanted(name, got[0][:16]) and not name.lower().endswith("settings.xml.rels"):
                    got = []
                    break
            if bad:
                why = (la.archive_error_string(a) or b"").lower()
                if name.lower().endswith(RUN + PACK + SIDE):
                    out.note("password" if b"encrypt" in why or b"passphrase" in why or b"password" in why else "broken")
                continue
            if size > MAX_ONE:
                out.note("many")
            if not got or size > MAX_ONE:
                continue
            data = b"".join(got)
            if name.lower().endswith("vbaproject.bin"):
                macros(data, out)
            elif name.lower().endswith("settings.xml.rels"):
                for tag in re.findall(rb"<Relationship\b[^>]{0,2000}>", data):
                    m = re.search(rb"""Target\s*=\s*["']((?:https?://|file:|\\\\)[^"']{4,400})""", tag, re.I)
                    if m and b"attachedTemplate" in tag:
                        out.commands.append(["template", m.group(1).decode("utf-8", "replace")])
            else:
                out.save(name, data)
        else:
            out.note("many")
    finally:
        la.archive_read_free(a)


# ------------------------------------------------------------------ старые документы Office и макросы

def ole(b):
    """Файл OLE (старые doc/xls, vbaProject.bin) → {имя потока: содержимое}."""
    sz, mini = 1 << struct.unpack_from("<H", b, 30)[0], 1 << struct.unpack_from("<H", b, 32)[0]
    if sz not in (512, 4096) or mini != 64:
        return {}
    cut, mstart = struct.unpack_from("<I", b, 56)[0], struct.unpack_from("<I", b, 60)[0]
    sec = lambda i: b[(i + 1) * sz:(i + 2) * sz]
    fats = list(struct.unpack_from("<109I", b, 76))
    nxt, k = struct.unpack_from("<I", b, 68)[0], 0
    while nxt < 0xFFFFFFFA and k < 200 and len(sec(nxt)) == sz:
        x = struct.unpack(f"<{sz // 4}I", sec(nxt))
        fats += x[:-1]
        nxt, k = x[-1], k + 1
    fat = []
    for s in list(dict.fromkeys(fats))[:len(b) // (sz * sz // 4) + 2]:      # больше таблиц, чем нужно файлу такого размера, не бывает
        if s < 0xFFFFFFFA and len(sec(s)) == sz:
            fat += struct.unpack(f"<{sz // 4}I", sec(s))

    def chain(i, table, get):
        res, been = [], set()
        while i < len(table) and i not in been:
            been.add(i)
            res.append(get(i))
            i = table[i]
        return b"".join(res)
    d = chain(struct.unpack_from("<I", b, 48)[0], fat, sec)
    mfat = chain(mstart, fat, sec)
    mfat = struct.unpack(f"<{len(mfat) // 4}I", mfat[:len(mfat) // 4 * 4])
    ents = []
    for i in range(0, min(len(d), 128 * 5000) - 127, 128):
        n = struct.unpack_from("<H", d, i + 64)[0]
        ents.append((d[i:i + max(0, min(n, 64) - 2)].decode("utf-16le", "replace"), d[i + 66], *struct.unpack_from("<II", d, i + 116)))
    root = next((e for e in ents if e[1] == 5), None)
    small = chain(root[2], fat, sec) if root else b""
    return {f"{i}:{e[0]}": (chain(e[2], mfat, lambda x: small[x * 64:x * 64 + 64]) if e[3] < cut else chain(e[2], fat, sec))[:e[3]]
            for i, e in enumerate(ents) if e[1] == 2}


def unvba(b):
    """Распаковать текст макроса (MS-OVBA 2.4.1)."""
    out, i = bytearray(), 1
    while i + 2 <= len(b) and len(out) < 8 << 20:
        h = struct.unpack_from("<H", b, i)[0]
        end, i = min(len(b), i + (h & 0xFFF) + 3), i + 2
        if h & 0x7000 != 0x3000:
            break
        if not h & 0x8000:
            out += b[i:end]
            i = end
            continue
        base = len(out)
        while i < end:
            flags = b[i]
            i += 1
            for bit in range(8):
                if i >= end:
                    break
                if not flags >> bit & 1:
                    out.append(b[i])
                    i += 1
                    continue
                if i + 2 > end:
                    i = end
                    break
                t = struct.unpack_from("<H", b, i)[0]
                i += 2
                bits = max(4, (len(out) - base - 1).bit_length())
                back, n = (t >> (16 - bits)) + 1, (t & (0xFFFF >> bits)) + 3
                if back > len(out) - base:
                    return bytes(out)
                for _ in range(n):
                    out.append(out[-back])
    return bytes(out)


def macros(data, out):
    for b in ole(data).values():
        at = next((m.start() for m in re.finditer(rb"\0Attribut", b) if m.start() >= 3 and b[m.start() - 3] == 1), -1)
        if at >= 0:
            t = unvba(b[at - 3:])
            if len(t) > 300 or re.search(rb"(?im)^\s*(?:private |public )?(?:sub|function) ", t):
                out.save(f"macro{len(out.files) + 1}.vba", t.decode("cp1251", "replace").encode("utf-8"))


# ------------------------------------------------------------------ установщик MSI

def msi(path, out):
    m, U = c.WinDLL("msi"), c.c_uint
    for f in ("MsiOpenDatabaseW", "MsiDatabaseOpenViewW", "MsiViewExecute", "MsiViewFetch", "MsiRecordGetStringW", "MsiRecordReadStream", "MsiCloseHandle",
              "MsiRecordGetInteger", "MsiRecordDataSize"):
        getattr(m, f).restype = U
    db = U()
    if m.MsiOpenDatabaseW(c.c_wchar_p(path), None, c.byref(db)):
        return out.note("closed")

    def text(r, i):
        n = U(0)
        m.MsiRecordGetStringW(r, i, c.create_unicode_buffer(1), c.byref(n))
        n = U(min(n.value, 1 << 20) + 1)
        b = c.create_unicode_buffer(n.value)
        return b.value if m.MsiRecordGetStringW(r, i, b, c.byref(n)) in (0, 234) else ""      # 234: строка длиннее, берём начало

    def stream(r, i):
        got, left, b = [], min(m.MsiRecordDataSize(r, i), MAX_ONE), c.create_string_buffer(1 << 20)
        while left > 0:
            n = U(min(len(b), left))
            if m.MsiRecordReadStream(r, i, b, c.byref(n)) or not n.value:
                break
            got.append(b.raw[:n.value])
            left -= n.value
        return b"".join(got)

    def rows(sql):
        v = U()
        if m.MsiDatabaseOpenViewW(db, c.c_wchar_p(sql), c.byref(v)):
            return                                        # такой таблицы в этом установщике нет
        try:
            if not m.MsiViewExecute(v, 0):
                for _ in range(MAX_ITEMS):
                    r = U()
                    if m.MsiViewFetch(v, c.byref(r)):
                        break
                    yield r
                    m.MsiCloseHandle(r)
        finally:
            m.MsiCloseHandle(v)
    use = {}
    for r in rows("SELECT `Action`,`Type`,`Source`,`Target` FROM `CustomAction`"):
        name, kind, src, tgt = text(r, 1), m.MsiRecordGetInteger(r, 2) & 0x3F, text(r, 3), text(r, 4)
        if kind in (5, 6) or kind == 2 and src not in use:
            use[src] = kind                                  # программа или скрипт, спрятанные в самом установщике
        if kind in (2, 18, 34, 50) and tgt:
            out.commands.append(["msi", tgt])
        if kind in (37, 38) and tgt:
            out.save(f"{name}.{'js' if kind == 37 else 'vbs'}", tgt.encode("utf-8"))
    for r in rows("SELECT `Name`,`Data` FROM `Binary`"):
        n = text(r, 1)
        data = stream(r, 2) if n in use or m.MsiRecordDataSize(r, 2) < 50 << 20 else b""
        if n in use and data[:2] != b"MZ":
            out.save(n if n.lower().endswith((".js", ".vbs")) else n + (".js" if use[n] == 5 else ".vbs"), data)
        elif data[:2] == b"MZ" and len(data) > 64:
            pe = int.from_bytes(data[60:64], "little")
            if data[pe:pe + 4] == b"PE\0\0" and pe + 24 < len(data):      # библиотеки установщика рассчитаны на msiexec: их не запускаем, а только осматриваем
                out.save(n + (".msi.dll" if data[pe + 23] & 0x20 else "" if n.lower().endswith(".exe") else ".exe"), data)
    names = {}
    for r in rows("SELECT `File`,`FileName` FROM `File`"):
        names[text(r, 1)] = text(r, 2).split("|")[-1]
    cabs = [text(r, 1)[1:] for r in rows("SELECT `Cabinet` FROM `Media`") if text(r, 1).startswith("#")]
    for cab in cabs[:4]:
        for r in rows("SELECT `Name`,`Data` FROM `_Streams`"):
            if text(r, 1) == cab:
                tmp = os.path.join(out.dir, "~cab")
                with open(tmp, "wb") as f:
                    f.write(stream(r, 2))
                archive(tmp, out, names)
                os.remove(tmp)
                break
    m.MsiCloseHandle(db)


# ------------------------------------------------------------------ ярлык

def link(b, out):
    """Что запустит ярлык: программа, аргументы, адрес. Разбор по MS-SHLLINK."""
    flags, show, at = struct.unpack_from("<I", b, 20)[0], struct.unpack_from("<I", b, 60)[0], 76
    target = second = ""
    if flags & 1:
        n = struct.unpack_from("<H", b, at)[0]
        i, parts, end = at + 2, [], min(len(b), at + 2 + n)
        while i + 2 < end:                                 # путь по кусочкам: диск, папки, файл
            step = struct.unpack_from("<H", b, i)[0]
            if step < 4 or i + step > end:
                break
            item = b[i:i + step]
            if item[2] & 0x70 == 0x20:
                parts.append(item[3:].split(b"\0")[0].decode("mbcs", "replace").rstrip("\\"))
            elif item[2] & 0x70 == 0x30 and step > 16:
                short, e = item[14:].split(b"\0")[0].decode("mbcs", "replace"), item.find(b"\4\0\xef\xbe")
                if item[2] & 4:                            # имя записано по два байта на букву
                    short = item[14:].decode("utf-16le", "ignore").split("\0")[0]
                if e >= 4:                                 # длинное имя лежит в приписке, её вид зависит от возраста Windows
                    ver = struct.unpack_from("<H", item, e - 2)[0]
                    long = item[e - 4 + {3: 20, 7: 38, 8: 42}.get(ver, 46):].decode("utf-16le", "ignore").split("\0")[0]
                    short = long or short
                parts.append(short)
            i += step
        target = "\\".join(parts)
        at += 2 + n
    if flags & 2 and at + 28 <= len(b):
        size, _, lf, _, base, net, tail = struct.unpack_from("<7I", b, at)

        def word(o):
            return b[at + o:at + size].split(b"\0")[0].decode("mbcs", "replace") if o < size else ""
        if lf & 1 and base < size:
            x, y = word(base), word(tail)
            second = x + ("\\" if x and y and not x.endswith("\\") else "") + y
        elif lf & 2 and net + 12 < size and at + net + 12 <= len(b):      # ярлык на файл с чужого сервера
            second = word(net + struct.unpack_from("<I", b, at + net + 8)[0]) + "\\" + word(tail)
        at += size
    if second and (not re.match(r"[A-Za-z]:", target) or second.lower() == target.lower()):
        target, second = second, ""
    got = {}
    for bit, k in ((4, "name"), (8, "rel"), (16, "dir"), (32, "args"), (64, "icon")):
        if flags & bit and at + 2 <= len(b):
            n = struct.unpack_from("<H", b, at)[0]
            raw = b[at + 2:at + 2 + n * (2 if flags & 0x80 else 1)]
            got[k], at = raw.decode("utf-16le" if flags & 0x80 else "mbcs", "replace"), at + 2 + len(raw)
    if flags & 0x200:                                     # путь с переменными: %windir%\...
        i = b.find(struct.pack("<II", 0x314, 0xA0000001), at)
        if i >= 0:
            target = b[i + 268:i + 788].decode("utf-16le", "replace").split("\0")[0] or target
    target = target or got.get("rel", "")
    args = re.sub(r"\s{8,}", " ", got.get("args", ""))    # команду прячут за сотнями пробелов
    out.commands.append(["link", f"{target} {args}".strip()[:8000]])
    if second and second.rsplit("\\", 1)[-1].lower() != target.rsplit("\\", 1)[-1].lower():      # в ярлыке записаны две разные цели: смотрим обе
        out.commands.append(["link", f"{second} {args}".strip()[:8000]])
    if len(got.get("args", "")) > 260 and re.search(r"\s{100,}", got["args"]):
        out.note("hidden_args")
    if show in (2, 6, 7):
        out.note("minimized")


# ------------------------------------------------------------------ программы, собранные из кода на Python (PyInstaller)

def frozen(path, out):
    """Достаём сам код, не запуская. Строки в нём лежат открытым текстом."""
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - (4 << 20)))
        tail = f.read()
        at = tail.rfind(b"MEI\014\013\012\013\016")
        if at < 0 or at + 20 > len(tail):
            return
        total, toc, n = struct.unpack(">III", tail[at + 8:at + 20])
        for cookie in (88, 24):                            # вид записи зависит от возраста сборщика
            start = size - len(tail) + at + cookie - total
            if start < 0:
                continue
            f.seek(max(0, start + toc))
            table, i, rows = f.read(min(n, 8 << 20)), 0, []
            while i + 18 <= len(table) and len(rows) < MAX_ITEMS:
                step, pos, packed, full, flag, typ = struct.unpack(">IIIIBc", table[i:i + 18])
                if step < 18 or typ not in b"bdlmMnosxzZ":
                    rows = []
                    break
                rows.append((table[i + 18:i + step].split(b"\0")[0].decode("utf-8", "replace"), pos, packed, flag, typ))
                i += step
            if rows:
                break

        def get(pos, packed, flag):
            f.seek(start + pos)
            b = f.read(min(packed, MAX_ONE))
            try:
                return zlib.decompressobj().decompress(b, MAX_ONE) if flag else b
            except zlib.error:
                out.note("broken")
                return b""
        entry = [get(pos, packed, flag) for name, pos, packed, flag, typ in rows if typ == b"s" and name != "pyiboot01_bootstrap"]
        if entry:
            out.save("entry.bin", b"\n".join(entry))
            out.index()                                    # главное уже достали: испорченный каталог модулей его не отнимет
        mods, room = [], 60 << 20
        for name, pos, packed, flag, typ in rows:
            z = get(pos, packed, flag) if typ in (b"z", b"Z") else b""
            if z[:4] != b"PYZ\0" or len(z) < 12:
                continue
            try:
                items = marshal.loads(z[struct.unpack(">I", z[8:12])[0]:])
                for k, v in (items.items() if isinstance(items, dict) else items):
                    k = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                    if k.split(".")[0] in sys.stdlib_module_names:
                        continue
                    if room <= 0:
                        out.note("many")
                        break
                    try:
                        mods.append(zlib.decompressobj().decompress(z[v[1]:v[1] + v[2]], 20 << 20))
                        room -= len(mods[-1])
                    except zlib.error:                     # код зашифрован самим сборщиком
                        out.note("closed")
            except (ValueError, EOFError, TypeError, IndexError, KeyError):
                out.note("broken")
        if mods:
            out.save("modules.bin", b"\n".join(mods))


# ------------------------------------------------------------------ приложения на Electron (app.asar)

CODE = (".js", ".cjs", ".mjs", ".html", ".htm", ".json", ".node", ".jsc", ".ps1", ".bat", ".cmd", ".vbs", ".exe", ".dll")


def asar(path, out):
    """Программа на Electron — это браузер, а её собственный код лежит рядом в одном файле. Свой код и чужие библиотеки кладём отдельно."""
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        f.seek(0)
        _, hlen, _, n = struct.unpack("<4I", f.read(16))
        if not 2 <= n <= min(64 << 20, size):
            raise ValueError("оглавление не читается")
        base, todo, rows = 8 + hlen, [("", json.loads(f.read(n)))], []
        while todo:
            at, d = todo.pop()
            for k, v in d.get("files", {}).items():
                p = at + "/" + k
                if "files" in v:
                    todo.append((p, v))
                elif len(rows) >= 200000:
                    out.note("many")
                elif v.get("offset") is not None and not v.get("unpacked"):
                    rows.append((p, base + int(v["offset"]), int(v.get("size", 0))))
        own, libs, room = [], [], [48 << 20, 60 << 20]
        for p, at, n in sorted(rows, key=lambda r: ("/node_modules/" in r[0], r[2])):      # короткие первыми: большой файл-пустышка не вытеснит код
            if not p.lower().endswith(CODE) or at < 0 or n <= 0:
                continue
            lib = "/node_modules/" in p
            f.seek(at)
            if f.read(2) == b"MZ":
                f.seek(at)
                out.save("bin_" + p.rsplit("/", 1)[-1], f.read(min(n, 64 << 20)))
                continue
            if n > room[lib]:
                out.note("many")
                continue
            room[lib] -= n
            f.seek(at)
            (libs if lib else own).append(f"\n// {p}\n".encode("utf-8", "replace") + f.read(n))
    if own:
        out.save("entry.bin", b"".join(own))
    if libs:
        out.save("modules.bin", b"".join(libs))


# ------------------------------------------------------------------ приложения Android

ATTR = {0x01010003: "name", 0x01010006: "permission", 0x0101000F: "debuggable", 0x01010270: "target"}


def axml(b):
    """Двоичный AndroidManifest.xml → [(тег, {свойство: значение})]"""
    if b[:2] != b"\3\0":
        raise ValueError("не AXML")
    strs, ids, out, at = [], [], [], 8
    while at + 8 <= len(b):
        kind, _, size = struct.unpack_from("<HHI", b, at)
        if size < 8 or at + size > len(b):
            break
        if kind == 1 and not strs:                         # таблица строк
            n, _, flags, start = struct.unpack_from("<4I", b, at + 8)
            for i in range(min(n, 50000)):
                p = at + start + struct.unpack_from("<I", b, at + 28 + 4 * i)[0]
                if flags & 0x100:                          # UTF-8: сначала длина в знаках, потом в байтах
                    p += 2 if b[p] & 0x80 else 1
                    ln, p = ((b[p] & 0x7F) << 8 | b[p + 1], p + 2) if b[p] & 0x80 else (b[p], p + 1)
                    strs.append(b[p:p + ln].decode("utf-8", "replace"))
                else:
                    ln = struct.unpack_from("<H", b, p)[0]
                    ln, p = ((ln & 0x7FFF) << 16 | struct.unpack_from("<H", b, p + 2)[0], p + 4) if ln & 0x8000 else (ln, p + 2)
                    strs.append(b[p:p + 2 * ln].decode("utf-16-le", "replace"))
        elif kind == 0x180:                                # номера стандартных свойств: имена могли стереть
            ids = struct.unpack_from(f"<{(size - 8) // 4}I", b, at + 8)
        elif kind == 0x102 and len(out) < 20000:           # начало тега
            tag = struct.unpack_from("<I", b, at + 20)[0]
            first, step, cnt = struct.unpack_from("<3H", b, at + 24)
            got = {}
            for i in range(cnt):
                _, name, raw, _, _, typ, val = struct.unpack_from("<IIIHBBI", b, at + 16 + first + step * i)
                key = ATTR.get(ids[name]) if name < len(ids) else None
                key = key or (strs[name] if name < len(strs) else "")
                got[key] = strs[val] if typ == 3 and val < len(strs) else strs[raw] if raw < len(strs) else val
            out.append((strs[tag] if tag < len(strs) else "", got))
        at += size
    return out


def apk(z, path, out):
    """Приложение Android: запускать его негде, поэтому читаем, что оно просит и что прячет."""
    r = {"pkg": "", "perms": [], "guards": [], "actions": [], "icon": False, "debug": False, "target": 0, "inner": [], "signed": False}
    names = z.namelist()[:MAX_ITEMS]
    with z.open("AndroidManifest.xml") as f:
        tags = axml(f.read(16 << 20))
    for tag, a in tags:
        name = str(a.get("name", ""))[:200]
        if tag == "manifest":
            r["pkg"] = str(a.get("package", ""))[:200]
        elif tag.startswith("uses-permission"):
            r["perms"].append(name)
        elif tag == "uses-sdk":
            r["target"] = a.get("target") if isinstance(a.get("target"), int) else 0
        elif tag == "application":
            r["debug"] = bool(a.get("debuggable"))
        elif tag in ("service", "receiver") and a.get("permission"):
            r["guards"].append(str(a["permission"])[:200])
        elif tag == "action":
            r["actions"].append(name)
        elif tag == "category" and name in ("android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"):
            r["icon"] = True
    if not r["pkg"]:                                       # паспорт нарочно испорчен или разобран не весь: молчать об этом нельзя
        raise ValueError("паспорт приложения не читается")
    for k in ("perms", "guards", "actions"):
        r[k] = sorted(set(r[k]))[:300]
    for n in names:                                        # второе приложение или код, спрятанные среди картинок
        main = re.fullmatch(r"classes\d*\.dex", n)
        if not main and (n.startswith(("assets/", "res/")) or "/" not in n) and len(r["inner"]) < 20:
            try:
                with z.open(n) as f:
                    head = f.read(4)
                    if head == b"dex\n" or head == b"PK\3\4" and n.lower().endswith(".apk"):
                        r["inner"].append(n[:200])
            except Exception:
                out.note("broken")
        if main:
            with z.open(n) as f:
                out.save(n, f.read(64 << 20))
    r["signed"] = any(re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I) for n in names)
    with open(path, "rb") as f:                            # подпись новых версий лежит перед оглавлением архива
        f.seek(max(0, z.start_dir - 16))
        r["signed"] = r["signed"] or f.read(16) == b"APK Sig Block 42"
    out.apk = r


def main(job):
    with open(job, encoding="utf-8") as f:
        j = json.load(f)
    tempfile.tempdir = j["out"]
    out = Out(j["out"])
    try:
        with open(j["file"], "rb") as f:
            head = f.read(8)
            if j["name"].lower().endswith(".asar"):
                asar(j["file"], out)
            elif head[:2] == b"MZ":
                frozen(j["file"], out)
            elif head == b"\x4c\0\0\0\1\x14\2\0":
                link(head + f.read(1 << 20), out)
            elif head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                if j["name"].lower().endswith((".msi", ".msp")):
                    msi(j["file"], out)
                else:
                    macros(head + f.read(100 << 20), out)
            else:
                z = None
                if head[:4] == b"PK\3\4":
                    try:
                        z = zipfile.ZipFile(j["file"])
                    except (zipfile.BadZipFile, OSError):
                        pass
                if z and "AndroidManifest.xml" in z.NameToInfo and any(n.endswith(".dex") and "/" not in n for n in z.NameToInfo):
                    apk(z, j["file"], out)
                else:
                    archive(j["file"], out)
    except Exception as e:
        out.note("broken")
        out.notes.append("!" + type(e).__name__ + ": " + str(e)[:200])
    out.index()


if __name__ == "__main__":
    main(sys.argv[1])
