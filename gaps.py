"""Что сканер не досмотрел. «Чисто» про файл, внутрь которого не заглянули, — обман, поэтому такие файлы называем прямо."""
import io
import os
import zipfile

# в таких файлах программ быть не должно: если внутри программа, её переименовали
PLAIN_EXT = {".txt", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".mp3", ".mp4", ".avi", ".mkv",
             ".log", ".tmp", ".dat", ".bin", ".csv", ".json", ".xml", ".html", ".htm", ".css", ".ini", ".cfg", ".md", ".db", ".bak", ".old", ""}
MEMBER, TOTAL, ENTRIES, DEEP = 200 * 2 ** 20, 1500 * 2 ** 20, 20000, 3


def program_inside(path):
    """Программа Windows по первым байтам, как бы файл ни назывался."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ" and f.seek(0, 2) > 96
    except OSError:
        return False


def split_clam(found):
    """Ответы ClamAV: (настоящие находки, под паролем, разобраны не до конца)."""
    locked = [p for p, n in found.items() if n.startswith("Heuristics.Encrypted")]
    cut = [p for p, n in found.items() if n.startswith("Heuristics.Limits.Exceeded")]
    skip = set(locked) | set(cut)
    return {p: n for p, n in found.items() if p not in skip}, locked, cut


def note(locked=(), cut=(), unread=0):
    """Пометка для задачи: короткие имена, без повторов. Пусто — всё досмотрено."""
    short = lambda L: [os.path.basename(p) for p in dict.fromkeys(L)]
    g = {"locked": short(locked)[:20], "cut": short(cut)[:20], "unread": unread, "n": len(set(locked) | set(cut)) + unread}
    return g if g["n"] else None


def tell(g, emit):
    if not g:
        return
    if g["locked"]:
        emit("Под паролем, внутрь не заглянуть: " + ", ".join(g["locked"]))
    if g["cut"]:
        emit("Разобрано не до конца: " + ", ".join(g["cut"]))
    if g["unread"]:
        emit(f"Не удалось прочитать файлов: {g['unread']}")


def verdict(g, single):
    if single:
        return ["unknown", "Под паролем, внутрь не заглянуть" if g["locked"] else "Разобрал не до конца" if g["cut"] else "Не смог прочитать файл"]
    return ["clean", f"Угроз нет, не досмотрел файлов: {g['n']}"]


def zip_members(src, state, depth=0):
    """Содержимое zip (и вложенных zip) по одному файлу: (имя, байты). Что не вышло прочитать, остаётся в state."""
    try:
        z = zipfile.ZipFile(src)
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError):
        return
    with z:
        for i in z.infolist():
            if i.is_dir():
                continue
            if i.flag_bits & 1:
                state["locked"] = True
                continue
            state["n"] = state.get("n", 0) + 1
            if state["n"] > ENTRIES or i.file_size > MEMBER or state.get("sum", 0) + i.file_size > TOTAL:
                state["cut"] = True
                if state["n"] > ENTRIES:
                    return
                continue
            try:
                with z.open(i) as f:
                    b = f.read(MEMBER + 1)                  # размер в заголовке может врать
            except Exception:
                state["cut"] = True
                continue
            state["sum"] = state.get("sum", 0) + len(b)
            if len(b) > MEMBER:
                state["cut"] = True
                continue
            yield i.filename, b
            if b[:4] == b"PK\x03\x04":
                if depth + 1 >= DEEP:
                    state["cut"] = True
                else:
                    yield from zip_members(io.BytesIO(b), state, depth + 1)
