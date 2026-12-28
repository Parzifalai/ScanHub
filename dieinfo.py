"""Detect It Easy: чем собран файл и не спрятан ли его код упаковщиком или защитой. Вирусы не ищет, поэтому вердикта «опасно» здесь не бывает."""
import json
import os
import subprocess
import tempfile
import time

import live

HIDE = {"packer": "сжат упаковщиком", "protector": "закрыт защитой", "protection": "закрыт защитой", "cryptor": "зашифрован", "joiner": "склеен из нескольких файлов"}
BOX = {"installer": "установщик", "sfx": "самораспаковывающийся архив"}
MADE = ("compiler", "library", "game engine", "player", "linker")
LIMIT, MOST = 180, 20


def ask(exe, path, stopped):
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen([exe, "-j", path], cwd=os.path.dirname(exe), stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, creationflags=0x08000000)
        end = time.time() + LIMIT
        while p.poll() is None:
            if stopped() or time.time() > end:
                p.kill()
                p.wait(10)
                return None
            time.sleep(.05)
        out.seek(0)
        return out.read(4 << 20).decode("utf-8", "replace")


def read(text):
    """Ответ программы → {hide, box, made, type} или None, если его не понять."""
    try:
        d = json.loads(text[text.index("{"):text.rindex("}") + 1])
        parts = [x for x in d["detects"] if isinstance(x, dict)]
    except (ValueError, KeyError, TypeError):
        return None
    res = {"hide": [], "box": [], "made": [], "type": str((parts[0] if parts else {}).get("filetype") or "")[:20]}
    for part in parts[:1]:                                  # первая часть и есть сам файл, остальное лежит внутри него
        for v in part.get("values") or []:
            if not isinstance(v, dict):
                continue
            kind, name = str(v.get("type") or "").lower(), " ".join(str(v.get("name") or "").split())[:60]
            ver = " ".join(str(v.get("version") or "").split())[:30]
            if not name or name == "Unknown":
                continue
            where = "hide" if kind in HIDE else "box" if kind in BOX else "made" if kind in MADE else ""
            if where and name not in [x["name"] for x in res[where]]:
                res[where].append({"kind": kind, "name": name, "version": ver})
    res["made"].sort(key=lambda x: MADE.index(x["kind"]))
    if any(x["kind"] == "compiler" for x in res["made"]):
        res["made"] = [x for x in res["made"] if x["kind"] != "linker"]
    return res


def label(r):
    if r["hide"]:
        return f"Файл {HIDE[r['hide'][0]['kind']]}: {r['hide'][0]['name']}"
    if r["box"]:
        return f"Упаковщика нет, это {BOX[r['box'][0]['kind']]}: {r['box'][0]['name']}"
    if r["made"]:
        return f"Упаковщика нет, собран в {r['made'][0]['name']}"
    return "Не узнал, чем собран файл"


def scan(exe, target, emit, stopped, details, more=(), most=None):
    import services
    live.stage("look")
    files, rest = services.files_for(target, most or MOST)
    files += list(more)
    if not files:
        emit("В папке нет программ, скриптов или архивов.")
        return 0, ["clean", "Нечего проверять"]
    if rest:
        emit(f"Файлов много, смотрю {len(files)} главных, ещё {rest} пропущено.")
    bad = 0
    live.tell(count=len(files))
    for i, f in enumerate(files, 1):
        if stopped():
            return 4, ["unknown", "Остановлено"]
        if len(files) > 1:
            live.tell(pct=(i - 1) / len(files), done=i - 1)
        r = read(ask(exe, f, stopped) or "")
        if stopped():
            return 4, ["unknown", "Остановлено"]
        if r is None:
            bad += 1
            emit(f"{os.path.basename(f)}: разобрать не вышло")
            continue
        details.append({"file": f, "name": os.path.basename(f), **r, "label": label(r)})
        emit(f"{os.path.basename(f)}: {label(r)}")
        for k, title in (("hide", "код скрыт"), ("box", "вид файла"), ("made", "собран с помощью")):
            if r[k]:
                emit(f"  {title}: " + ", ".join(f"{x['name']} {x['version']}".strip() for x in r[k][:12]))
    if bad == len(files):
        return 3, ["error", "Файл разобрать не вышло"]
    if len(details) == 1 or more and details and not any(d["hide"] for d in details):
        return 0, ["unknown", details[0]["label"]]
    n = sum(bool(d["hide"]) for d in details)
    return 0, ["unknown", f"Со скрытым кодом: {n} из {len(details)}"]
