"""«Полигон» — свой движок ScanHub: показывает, что незнакомый файл СДЕЛАЕТ, не запуская его в Windows.

1. Паспорт: тип, подпись, имя, правила YARA, признаки из hunter.py. Скрипты читаем, снимая слои шифровки.
2. Прогон: файл живёт в эмуляторе Sogen на поддельном ПК с приманками (polygon_pc.py), поступки пишет polygon_worker.py
   в отдельном урезанном процессе (polygon_box.py). Сон на сутки проходит за доли секунды: часы там ненастоящие.
3. Цепочка: то, что файл выложил на диск, проверяется так же.
4. Вывод словами (polygon_judge.py). «Плохого не увидел» — не то же самое, что «безопасен», и движок так и пишет.
Sogen (GPL-2.0) скачивается отдельно, с закреплённой суммой, в архив ScanHub не входит.
"""
import hashlib
import io
import itertools
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile

import live
import needs
import starts
import polygon_box as box
import polygon_judge as judge
from polygon_worker import STUB
import polygon_pc as pc
import system

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "data", "polygon")
SOGEN = "0.0.1.dev8171"
WHEELS = (
    ("https://files.pythonhosted.org/packages/5a/b6/22f0cdcb44b9cff7c40ffae844006c6379e65aad63820f18588dfa451021/sogen-0.0.1.dev8171-cp310-abi3-win_amd64.whl",
     "f8e587d11bbbd2bf21959be6806b3a8a8b91bacd7745306bf18a3768ac7fa230"),
    ("https://files.pythonhosted.org/packages/89/3e/e33c10a7b0a728e83d492673612146ed7cd47c5d28c242969b4296cb6265/nanobind_backend-1.0.0-cp314-cp314-win_amd64.whl",
     "b0eabf671c91fdcd6a61d2177aa434731680442aa2317de54acfabeac4a4cc06"),
)
BUDGET, BUDGET_DEEP = 150, 600                            # на файл со всем, что в нём лежит, секунд
DOCS = (".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xlam", ".pptx", ".pptm", ".doc", ".xls", ".ppt")
MAX_RUNS, MAX_DEPTH, MAX_SAMPLE, MAX_REPORT = 5, 2, 300 << 20, 12 << 20
_SYS = "c:/windows/system32/"
HOSTS = {**dict.fromkeys((".bat", ".cmd"), ("cmd.exe", 'cmd.exe /d /c "{}"')),
         **dict.fromkeys((".jse", ".vbs", ".vbe", ".wsf"), ("cscript.exe", 'cscript.exe //nologo "{}"')),
         ".js": ("cscript.exe", 'cscript.exe //nologo //e:{{F414C260-6AC0-11CF-B6D1-00AA00BBBB58}} "{}"')}
XOR = bytes(b ^ 0xA5 for b in range(256))
_busy = threading.Lock()


# ------------------------------------------------------------------ установка

def pkg_dir():
    return os.path.join(BASE, "sogen-" + SOGEN)


def installed():
    return os.path.isfile(os.path.join(pkg_dir(), "ready"))


def why_not():
    """Почему полигон не может работать на этом ПК (или пусто)."""
    if sys.version_info[:2] != (3, 14) or sys.maxsize < 2 ** 32 or os.environ.get("PROCESSOR_IDENTIFIER", "").startswith("ARM"):
        return "Mirage нужен обычный 64-битный ПК (Intel или AMD) и встроенный в ScanHub Python 3.14."
    return ""


def _sweep():
    """Убрать свои временные папки, оставшиеся после внезапного закрытия (старше часа)."""
    for n in os.listdir(_base()):
        p = os.path.join(BASE, n)
        try:
            if n.startswith(("run_", "kids_", "get_")) and time.time() - os.path.getmtime(p) > 3600:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def _base():
    os.makedirs(BASE, exist_ok=True)
    return BASE


# библиотеки Microsoft Visual C++: на новой Windows их нет, пока их не принесёт какая-нибудь программа
RUNTIME = ("https://files.pythonhosted.org/packages/57/99/0571bb13baed5596b7b941254a51ed1bb70fa81e6f8d2bac25b104a84aa3/msvc_runtime-14.51.36231-cp314-cp314-win_amd64.whl",
           "55a017355394fa78f87dbab6967cf2131398671ca0a77f8c97dadfc6c6f3de38")
RUNTIME_DLLS = ("msvcp140.dll", "msvcp140_atomic_wait.dll")


def _fetch(url, want):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ScanHub"}), timeout=60) as r:
        data = r.read(64 << 20)
    if hashlib.sha256(data).hexdigest() != want:
        raise RuntimeError("Скачанный файл не совпал с проверенным: ничего не установлено. Попробуй позже.")
    return zipfile.ZipFile(io.BytesIO(data))


def _runtime(folder, emit):
    """Положить рядом с эмулятором библиотеки Microsoft, если в Windows их нет. В саму Windows ничего не ставим."""
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if all(os.path.isfile(os.path.join(sys32, n)) for n in RUNTIME_DLLS):
        return
    emit("Скачиваю библиотеки Microsoft Visual C++…")
    got = {}
    with _fetch(*RUNTIME) as z:
        for n in z.namelist():
            low = n.rsplit("/", 1)[-1].lower()
            if low in RUNTIME_DLLS and low not in got:
                got[low] = os.path.join(folder, low)
                with open(got[low], "wb") as f:
                    f.write(z.read(n))
    signed = system.signatures(list(got.values()))
    if len(got) < len(RUNTIME_DLLS) or any(signed.get(p, {}).get("status") != "Valid" or "Microsoft" not in signed[p].get("signer", "") for p in got.values()):
        raise RuntimeError("Библиотеки Microsoft не прошли проверку подписи: ничего не установлено. Попробуй позже.")


def install(emit=print):
    if why_not():
        raise RuntimeError(why_not())
    if installed():
        emit("Эмулятор уже скачан.")
        return
    with box.alone() as mine:
        if not mine:
            raise RuntimeError("Mirage занят другой проверкой. Попробуй позже.")
        if not installed():                                # пока ждали, его мог скачать другой процесс
            _install(emit)
    emit("Готово: Mirage можно запускать.")


def _install(emit):
    tmp = tempfile.mkdtemp(prefix="get_", dir=_base())
    try:
        for url, want in WHEELS:
            emit(f"Скачиваю {url.rsplit('/', 1)[1].split('-')[0]}…")
            with _fetch(url, want) as z:
                z.extractall(tmp)
        _runtime(tmp, emit)
        open(os.path.join(tmp, "ready"), "w").close()
        shutil.rmtree(pkg_dir(), ignore_errors=True)
        os.replace(tmp, pkg_dir())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ прогон

def _neighbours(path, guest_dir):
    """Библиотеки рядом с программой: без них многие не запускаются. Только чтение и только они, а не вся папка."""
    out, sides, me = [], [], os.path.basename(path).lower()
    stem = os.path.splitext(me)[0]
    try:
        ver = lambda s: tuple(int(x) for x in s.split(".")) if re.fullmatch(r"\d{1,9}(?:\.\d{1,9})+", s) else ()      # noqa: E731
        with os.scandir(os.path.dirname(path)) as every:
            every = sorted(itertools.islice(every, 3000), key=lambda e: (ver(e.name), e.name))
        for e in every:
            low = e.name.lower()
            if low != me and e.is_file(follow_symlinks=False) and (low.endswith((".dll", ".manifest")) or low in (me + ".config", stem + ".runtimeconfig.json", stem + ".deps.json")):
                if len(out) < 250:
                    out.append((e.path, guest_dir + low, "ro"))
            elif e.is_dir(follow_symlinks=False) and os.path.isfile(os.path.join(e.path, low + ".manifest")):      # так устроены Chrome и Edge
                sides.append(e.path)
        if sides:                                          # после обновления лежат две версии: берём ту, что вписана в саму программу
            versions = [d for d in sides if ver(os.path.basename(d))][-6:]
            if versions:
                with open(path, "rb") as f:
                    data = f.read(64 << 20)
                versions = [next((d for d in reversed(versions) if os.path.basename(d).encode() in data or os.path.basename(d).encode("utf-16le") in data), versions[-1])]
            sides = versions + [d for d in sides if not ver(os.path.basename(d))][:8]      # остальные папки — отдельные части вроде Microsoft.VC90.CRT: нужны все
        for side in sides:
            have = {g for _, g, _ in out}
            names = sorted((x for x in os.listdir(side) if x.lower().endswith((".dll", ".manifest")) and os.path.isfile(os.path.join(side, x))), key=lambda x: not x.lower().endswith(".manifest"))
            out += [(os.path.join(side, x), guest_dir + x.lower(), "ro") for x in names if guest_dir + x.lower() not in have][:60]
    except OSError:
        pass
    return out


def foreign_dll(path):
    """Лежит ли рядом с подписанной программой чужая библиотека с именем системной: программа загрузит её вместо настоящей."""
    sys32 = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32")
    if os.path.normcase(os.path.realpath(path)).startswith(os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows")) + os.sep):
        return False
    near = [f for f, _, _ in _neighbours(path, "") if f.lower().endswith(".dll") and not judge.SHARED_DLL.match(os.path.basename(f).lower())
            and os.path.isfile(os.path.join(sys32, os.path.basename(f)))][:40]
    signed = system.signatures(near) if near else {}
    return any(signed.get(f, {}).get("status") != "Valid" for f in near)


_LATIN = dict(zip("абвгдеёжзийклмнопрстуфхцчшщъыьэюя", "a b v g d e e zh z i y k l m n o p r s t u f h c ch sh sch _ y _ e yu ya".split()))


def _near(found, folder):
    """Клетка не видит папок хозяина ПК, поэтому соседние библиотеки кладём к ней копиями."""
    out, left = [], 700 << 20
    os.makedirs(folder)
    for i, (src, guest, mode) in enumerate(found):
        try:
            left -= os.path.getsize(src)
            if left < 0:
                break
            p = os.path.join(folder, f"{i}.bin")
            shutil.copyfile(src, p)
            out.append((p, guest, mode))
        except OSError:
            continue
    return out


def run(path, name, kind, limit, stopped=lambda: False, neighbours=True, emit=lambda s: None, args=""):
    """Прогон; если эмулятор споткнулся о незнакомый вызов Windows — ещё раз, уже без него. → (отчёт, приманки, диск, снимки памяти)"""
    skip, parts, end = ["NtUserDoInitMessagePumpHook", "NtUserDoUninitMessagePumpHook"], [], time.time() + limit * 1.5
    while True:
        res = _run(path, name, kind, max(10, min(limit, int(end - time.time()))), stopped, neighbours, emit, args, skip, parts)
        rep, bad = res[0], res[0].get("detail", "")
        need = re.search(r"side-by-side assembly: ([\w.\-]{1,80}), version=([\d.]{1,40})", rep.get("error") or "")
        if need and need.groups() not in parts and len(parts) < 4 and time.time() < end and not stopped():
            parts.append(need.groups())                    # программа требует описание своей библиотеки: составляем его сами
            continue
        if rep.get("stop") == "break" and rep.get("reason") != "unimplemented_syscall" and len(rep.get("last", ())) == 3:
            # эмулятор встал на одном вопросе к Windows: в следующий раз отвечаем на него «не поддерживается»
            n, cls, count = rep["last"]
            bad = f"{n}:{cls}" if n.startswith(("NtQueryInformation", "NtSetInformation")) else f"{n}#{count}"
        elif rep.get("reason") != "unimplemented_syscall":
            return res
        if not re.fullmatch(r"Nt\w{3,60}([:#]\d{1,10})?", bad) or bad in skip or len(skip) >= 14 or time.time() > end or stopped():
            return res
        skip.append(bad)


_cage = {"full": None}                                    # годится ли на этом ПК полная клетка; None — ещё не проверяли


def _full(stopped):
    """Полную клетку пробуем один раз и на программе самой Windows. По незнакомому файлу так решать нельзя:
    он мог бы притвориться сбоем, чтобы его перезапустили в клетке попроще."""
    if _cage["full"] is None:
        ok = False
        with box.alone():
            for _ in range(2):                             # одна случайная осечка — ещё не повод брать клетку попроще
                try:
                    rep = _run(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "hostname.exe"), "hostname.exe", "exe", 20, stopped, False,
                               lambda s: None, "", ["NtUserDoInitMessagePumpHook", "NtUserDoUninitMessagePumpHook"], (), True)[0]
                except OSError:
                    rep = {}
                if stopped():
                    return True
                ok = bool(rep.get("calls")) and box.last["container"]
                if ok:
                    break
                box.again()
        _cage["full"] = ok
    return _cage["full"]


def silent_args(path):
    """Установщики ждут нажатий. Если это обычный установщик, просим его поставиться молча: так видно, что внутри."""
    with open(path, "rb") as f:
        head = f.read(2 << 20)
    if b"Inno Setup" in head:
        return "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"
    if b"NullsoftInst" in head or b"Nullsoft Install" in head or b"Nullsoft.NSIS" in head:
        return "/S"
    return ""


ZONES = {"secret": "secrets", "user": "docs"}
PLACE = {**dict.fromkeys(("open", "read", "write", "write_open", "delete", "rename", "mkdir", "encrypt", "disk_full", "raw_disk", "patch_dll"), "files"),
         **dict.fromkeys(("reg_set", "reg_del", "reg_probe"), "registry"),
         **dict.fromkeys(("net", "net_send", "socket", "http", "dns", "download", "leak"), "net"),
         **dict.fromkeys(("run", "runas", "open_process", "kill_process", "list_processes", "remote_write", "remote_thread", "remote_alloc", "remote_context",
                          "service_new", "service_start", "service_open", "service_cfg", "service_ctl", "service_path", "load_driver", "reboot", "critical"), "apps"),
         **dict.fromkeys(("keys", "typed", "hook", "clip_get", "clip_set", "screenshot", "bitblt", "click", "message"), "desk"),
         "dpapi": "secrets", "sleep": "clock"}


def _peek(out, decoys, stopped):
    """Пока программа работает, раз в полсекунды берём её последние поступки для живого окна. Пишет их процесс, которому мы не верим:
    размер, вид и длину строк проверяем, а решений по ним не принимаем."""
    groups = {k.lower(): v[0] for k, v in decoys.items()}
    last, f = [0.0], os.path.join(out, "live.json")
    num = lambda x: int(x) if isinstance(x, (int, float)) and 0 <= x < 1e12 else 0      # noqa: E731

    def zone(kind, name):
        g = groups.get(name.lower().replace("/", "\\"), "")
        return ZONES.get(g.split(":")[0]) or PLACE.get(kind)

    def look():
        if time.time() - last[0] > 0.6:
            last[0] = time.time()
            try:
                if not os.path.islink(f) and not os.path.isjunction(out) and os.path.getsize(f) < 64 << 10:
                    with open(f, encoding="utf-8") as h:
                        r = json.load(h)
                    acts = [[num(e[0]), zone(str(e[1]), str(e[2]) if len(e) > 2 else ""), str(e[1])[:20], re.split(r"[\\/]", str(e[2]))[-1][:60] if len(e) > 2 else ""]
                            for e in r["last"][-14:]]
                    count = {}
                    for k, n in list(r["kinds"].items())[:80]:
                        if PLACE.get(k):
                            count[PLACE[k]] = count.get(PLACE[k], 0) + num(n)
                    clean = lambda x: "".join(c for c in x if c.isprintable())      # noqa: E731 — без невидимых знаков, которые переворачивают имя
                    live.tell(sec=num(r["sec"]), calls=num(r["calls"]), inside=num(r["inside"]), zones=count, acts=[[*a[:3], clean(a[3])] for a in acts if a[1] and a[2] in PLACE])
            except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
                pass
        return stopped()
    return look


def _run(path, name, kind, limit, stopped, neighbours, emit, args, skip, parts=(), full=None):
    tpl = pc.template(_base(), emit)
    full = _full(stopped) if full is None else full
    d = tempfile.mkdtemp(prefix="run_", dir=BASE)
    try:
        root, out = os.path.join(d, "pc"), os.path.join(d, "out")
        os.makedirs(out)
        os.makedirs(root)
        shutil.copytree(tpl, os.path.join(root, "registry"), ignore=shutil.ignore_patterns("ready"))
        decoys = pc.files(root)
        low = re.sub(r"[^\w.\-()\[\] ]", "_", name) or "file.exe"
        # Windows здесь английская: имя переводим в латиницу, иначе старые программы не нашли бы сами себя
        low = "".join(_LATIN.get(c.lower(), c if c.isascii() else "_") for c in low)
        base, dot = os.path.splitext(low.strip(" ."))      # точки и пробелы по краям, слишком длинные имена и имена устройств Windows сама не примет
        low = (base[:80].rstrip(" .") or "file") + dot[:20]
        if re.match(r"(?i)(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", low):
            low = "_" + low
        shown, low = low, low.lower()                      # программа видит своё имя таким, каким его видит человек
        if kind == "exe" and not low.endswith((".exe", ".scr", ".com")):
            low, shown = low + ".exe", shown + ".exe"
        seen = f"C:\\Users\\{pc.USER}\\Downloads\\{shown}"
        gdir = f"c:/users/{pc.USER.lower()}/downloads/"
        sample = os.path.join(root, "filesys", "c", "users", pc.USER.lower(), "downloads", low)
        shutil.copyfile(path, sample)
        job = {"face": pc.face(), "pkg": pkg_dir(), "sample": sample, "name": low, "guest": seen.replace("\\", "/"), "root": root, "out": out, "env": pc.ENV, "cwd": seen.rsplit("\\", 1)[0].replace("\\", "/") + "/",
               "drives": box.drives(d, os.environ.get("SystemRoot", "C:\\Windows")), "limit": limit, "decoys": list(decoys), "mounts": pc.mounts() + (_near(_neighbours(path, gdir), os.path.join(d, "near")) if neighbours else [])}
        job["skip"] = skip
        c = pc.catalog()
        if c:                                              # каталог компонентов Windows: в клетку он не виден, поэтому кладём копию
            f = os.path.join(d, "com.clb")
            try:
                shutil.copyfile(c, f)
                job["mounts"].append((f, "c:/windows/registration/r000000000016.clb", "ro"))
            except OSError:
                pass
        for i, (n, ver) in enumerate(parts):
            with open(path, "rb") as f:
                head = f.read(1 << 20)
            pe = int.from_bytes(head[60:64], "little")
            f = os.path.join(d, f"part{i}.manifest")
            with open(f, "w", encoding="utf-8") as h:
                h.write('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" '
                        f'name="{n}" version="{ver}" processorArchitecture="{"x86" if head[pe + 4:pe + 6] == bytes((0x4C, 1)) else "amd64"}"/></assembly>')
            g = gdir + n.lower() + ".manifest"
            job["mounts"] = [m for m in job["mounts"] if m[1] != g] + [(f, g, "ro")]
        if args and kind != "dll":
            job["command_line"] = "\"" + seen + "\" " + args
        host = HOSTS.get(os.path.splitext(low)[1]) if kind == "script" else None
        if host:
            job["guest"], job["command_line"] = _SYS + host[0], host[1].format(seen)
        if os.environ.get("POLYGON_DEBUG"):
            job["debug"] = True
        if kind == "dll":
            with open(path, "rb") as f:
                head = f.read(1 << 20)
            pe = int.from_bytes(head[60:64], "little")
            job["guest"] = "C:/Windows/" + ("SysWOW64" if head[pe + 4:pe + 6] == bytes((0x4C, 1)) else "System32") + "/rundll32.exe"
            job["command_line"] = "rundll32.exe \"" + seen + "\"," + (args or "#1")
        with open(os.path.join(d, "job.json"), "w", encoding="utf-8") as f:
            json.dump(job, f, ensure_ascii=False)
        box.low_dir(d, full)
        t0 = time.time()
        code = box.run([_python(), "-I", "-X", "utf8", os.path.join(HERE, "polygon_worker.py"), os.path.join(d, "job.json")], d, box.clean_env(d), limit + 45, _peek(out, decoys, stopped),
                       (os.path.join(HERE, "polygon_worker.py"), pkg_dir()), full)
        rep = read_report(os.path.join(out, "report.json"))
        if not rep and code and full is None and time.time() - t0 < 20 and not stopped():      # закрылся сразу, не начав: ПК был занят, пробуем ещё раз
            time.sleep(2)
            return _run(path, name, kind, limit, stopped, neighbours, emit, args, skip, parts, _full(stopped))
        if not rep:
            rep = {"error": "эмулятор завис" if code is None else "эмулятор закрылся с ошибкой", "events": [], "stop": "break", "repeats": {}}
        return rep, decoys, changes(root, decoys, sample), dumps(out, rep)
    finally:
        for _ in range(5):
            shutil.rmtree(d, ignore_errors=True)
            if not os.path.exists(d):
                break
            time.sleep(0.3)


def read_report(p):
    """Отчёт пишет процесс, которому мы не верим: размер, вид и длину строк проверяем."""
    try:
        if os.path.islink(p) or os.path.isjunction(os.path.dirname(p)) or os.path.getsize(p) > MAX_REPORT:
            return None
        with open(p, encoding="utf-8") as f:
            r = json.load(f)
        ev = [[e[0], *(x if isinstance(x, int) else str(x)[:1500] for x in e[1:])] for e in r.get("events", ())[:6000]
              if isinstance(e, list) and len(e) >= 2 and isinstance(e[1], str)]
        num = {k: r[k] for k in ("sec", "exit", "instructions", "calls") if isinstance(r.get(k), (int, float))}
        return {**num, "events": ev, "stop": str(r.get("stop", ""))[:20], "reason": str(r.get("reason", ""))[:60], "detail": str(r.get("detail", ""))[:200],
                "error": str(r["error"])[:300] if r.get("error") else None,
                "repeats": {str(k): v for k, v in r["repeats"].items() if isinstance(v, int)} if isinstance(r.get("repeats"), dict) else {},
                "dumps": [x for x in r.get("dumps", ())[:40] if isinstance(x, dict)], "say": str(r.get("say", ""))[:3000],
                "last": r["last"] if isinstance(r.get("last"), list) and len(r["last"]) == 3 and isinstance(r["last"][0], str) and all(isinstance(x, int) for x in r["last"][1:]) else []}
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return None


def dumps(out, rep):
    res = []
    if os.path.isjunction(out) or os.path.islink(out):
        return res
    for x in rep.get("dumps", ()):
        n = str(x.get("file"))
        p = os.path.join(out, n)
        if re.fullmatch(r"mem\d{1,2}\.bin", n) and os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) <= 32 << 20:
            with open(p, "rb") as f:
                res.append((str(x.get("kind")), f.read().translate(XOR)))
    return res


def changes(root, decoys, sample):
    """Диск поддельного ПК до и после. → {путь: (new|changed|gone, начало файла, sha256, весь файл, если это программа или скрипт)}"""
    base = os.path.join(root, "filesys", "c")
    if any(os.path.islink(p) or os.path.isjunction(p) for p in (root, os.path.dirname(base), base)):
        raise OSError("папка прогона подменена")           # иначе вместо поддельного диска прочитали бы настоящий
    res, me = {}, os.path.normcase(sample)
    # приманки — первыми и без пределов: иначе вирус спрятал бы порчу документов за тысячами пустых файлов
    for g, old in decoys.items():
        p = base
        for part in g[3:].split("\\"):
            p = os.path.join(p, part)
            if os.path.islink(p) or os.path.isjunction(p):
                res[g] = ("changed", b"", "", None)
                break
        else:
            if not os.path.isfile(p):
                res[g] = ("gone", b"", "", None)
                continue
            try:
                same = os.path.getsize(p) == len(old[1])
                if same:
                    with open(p, "rb") as h:
                        same = h.read() == old[1]
            except OSError:
                continue
            if not same:
                res[g] = ("changed", b"", "", None)
    left = {True: [1000, 512 << 20], False: [3000, 512 << 20]}      # у программ и скриптов свой запас, у остальных файлов свой
    for b, _, fs in os.walk(base):
        for f in fs:
            p = os.path.join(b, f)
            g = "c:\\" + os.path.relpath(p, base).lower()
            if g in decoys or os.path.normcase(p) == me or os.path.islink(p):
                continue
            try:
                with open(p, "rb") as h:
                    data = h.read(64)
                    prog = data[:2] == b"MZ" or g.endswith(judge.SCRIPTS)
                    if left[prog][0] <= 0 or left[prog][1] <= 0:
                        continue
                    data += h.read((64 << 20) - 64)
            except OSError:
                continue
            left[prog][0] -= 1
            left[prog][1] -= len(data)
            res[g] = ("new", data[:64], hashlib.sha256(data).hexdigest(), data if prog else None)
    return res


# ------------------------------------------------------------------ всё вместе

STOPS = {"exit": "дошла до конца сама", "idle": "сделала своё и ждёт человека", "time": "не успела закончить: время вышло", "break": "оборвалась: эмулятор не справился"}


def coverage(rep, kind="exe"):
    """Насколько прогону можно верить: full | part | none"""
    if kind == "dll" and rep.get("exit") == 0xC0000005 and not rep.get("error"):
        return "part"                                     # загрузилась и отработала, а упала потом: её вызвали без нужных данных
    if rep.get("error") or rep.get("stop") == "break" or rep.get("exit") in (0xC0000135, 0xC0000139, 0xC0000142, 0xC0000145, 0xC000007B, 0xC0000005, 0xC0000409):
        return "none"
    return "part" if rep.get("stop") == "time" else "full"


def analyze(path, emit=print, stopped=lambda: False, deep=False, progress=lambda s: None):
    """Проверить один файл. → (код, [уровень, подпись], подробности для окна или None)"""
    if why_not():
        emit(why_not())
        return 3, ["error", "Не для этого ПК"], None
    if not installed():
        emit("Эмулятор не скачан — нажми «Скачать эмулятор».")
        return 3, ["error", "Не скачан"], None
    if os.path.getsize(path) > MAX_SAMPLE:
        emit("Файл больше 300 МБ: Mirage такие не берёт.")
        return 5, ["unknown", "Слишком большой"], None
    if not _busy.acquire(blocking=False):
        emit("Жду, пока закончится другая проверка в Mirage…")
        while not _busy.acquire(timeout=0.5):
            if stopped():
                return 4, ["unknown", "Остановлено"], None
    try:
        with box.alone(stopped) as mine:
            if not mine:
                return 4, ["unknown", "Остановлено"], None
            return _analyze(path, emit, stopped, deep, progress)
    finally:
        _busy.release()


def _analyze(path, emit, stopped, deep, progress):
    case, cov, t0, boxed, opened = judge.Case(), judge.Coverage(), time.time(), set(), 0
    _sweep()
    with tempfile.TemporaryDirectory(prefix="kids_", dir=_base(), ignore_cleanup_errors=True) as kids:
        todo, seen, n = [(path, os.path.basename(path), 0)], set(), 0
        while todo and n < MAX_RUNS and not stopped() and time.time() - t0 < (BUDGET_DEEP if deep else BUDGET):
            p, name, depth = todo.pop(0)
            try:
                with open(p, "rb") as f:
                    sha = hashlib.file_digest(f, "sha256").hexdigest()
            except OSError as e:
                virus = getattr(e, "winerror", 0) == 225
                emit("Файл не открывается: " + ("его уже забрал антивирус." if virus else str(e)))
                if not depth:
                    return (1, ["threat", "Узнал антивирус"], None) if virus else (3, ["error", "Не открывается"], None)
                case.add("AV_TOOK", name) if virus else cov.miss("none", f"{name}: файл внутри не открылся")
                continue
            if sha in seen:
                continue
            if time.time() - t0 > (BUDGET_DEEP if deep else BUDGET):
                todo.insert(0, (p, name, depth))
                break
            seen.add(sha)
            if depth:
                emit(f"\nПроверяю и то, что было внутри: {name}")
            live.stage("passport", name=name)
            kind, trusted = judge.passport(case, p, name, emit, main=depth == 0)
            trusted = trusted and p not in case.loose and not (kind == "exe" and depth == 0 and foreign_dll(p))
            if kind in ("zip", "link"):
                live.stage("unpack")
                opened += 1
                if depth > MAX_DEPTH or opened > 12:
                    cov.miss("part", "слишком глубоко вложенные архивы")
                    emit("Слишком глубокая вложенность, дальше не разбираю.")
                    continue
                more, told, lost = inside(case, p, name, depth, kids, emit, stopped)
                todo += [(q, os.path.basename(q), depth + 1) for q in more[:20]]
                boxed.update(more)
                if lost or len(more) > 20:
                    cov.miss("part" if more or told else "none", f"{name}: внутрь попал не целиком")
                elif not more:
                    cov.append("static" if told or name.lower().endswith(DOCS) else "none")
                    if not told:
                        emit("Макросов и программ внутри нет." if name.lower().endswith(DOCS) else "Программ и скриптов внутри нет, запускать нечего.")
                continue
            if kind == "exe" and judge.frozen(p):
                emit("Программа собрана из кода на Python: достаю его и читаю отдельно.")
                _, code, _, notes = unpack(p, name, kids, stopped)
                for x in notes:
                    if x in INSIDE:
                        emit(INSIDE[x])
                for q in code:
                    with open(q, "rb") as f:
                        judge.python_code(case, f.read(), name, os.path.basename(q).startswith("entry"), trusted)
            if kind == "exe" and depth == 0:
                electron(case, p, trusted, kids, emit, stopped, cov)
            ext = os.path.splitext(name)[1].lower()
            if kind not in ("exe", "dll") and not (kind == "script" and ext in HOSTS):
                if ext in (".ps1", ".psm1"):               # PowerShell в эмуляторе и за четыре минуты не доходит до самого скрипта
                    emit("Скрипты PowerShell Mirage не запускает, а читает: раскрывает спрятанное и ищет опасные команды.")
                cov.miss("static", f"{name}: скрипт прочитан, но не запускался") if kind == "script" else cov.miss("none", f"{name}: такие файлы не запускаются")
                continue
            n += 1
            progress(f"прогон {n}")
            live.stage("run", run=n, acts=[], zones={}, sec=0, calls=0, inside=0, limit=judge.LONG if deep else judge.SHORT // (2 if depth else 1))
            args = silent_args(p) if kind == "exe" else case.entry.get(name.lower(), "") if kind == "dll" else ""
            emit("Запускаю на поддельном ПК…" + (" Это установщик, прошу его поставиться без вопросов." if args and kind == "exe" else ""))
            try:
                rep, decoys, disk, mem = run(p, name, kind, judge.LONG if deep else judge.SHORT // (2 if depth else 1), stopped, neighbours=depth == 0 or p in boxed, emit=emit, args=args)
            except OSError as e:
                emit(f"Прогон не начался: {e}")
                cov.miss("none", f"{name}: запустить не вышло")
                continue
            if stopped():
                break
            live.stage("judge")
            new = judge.assess(case, rep, decoys, disk, mem, sha, name, trusted, bool(args) and kind == "exe")
            if depth < MAX_DEPTH:                          # выложенное проверяем в любом случае, даже если сам скрипт вышел с ошибкой
                for g, (_, _, h, data) in new.items():
                    if data and h not in seen and data[:200] != STUB[:200] and len(todo) < 8:
                        q = os.path.join(tempfile.mkdtemp(dir=kids), os.path.basename(g))
                        with open(q, "wb") as f:
                            f.write(data)
                        todo.append((q, os.path.basename(g), depth + 1))
            c = coverage(rep, kind)
            if kind == "script" and (c == "none" or rep.get("exit")):      # обработчик не запустился или скрипт споткнулся: остаётся разбор текста
                cov.miss("static", f"{name}: скрипт прочитан, но до конца на поддельном ПК не выполнился")
                emit("Скрипт не доработал до конца, поэтому главное здесь — разбор его текста.")
                continue
            if c == "full":
                cov.append(c)
            else:
                cov.miss(c, f"{name}: " + ("на поддельном ПК не заработала" if c == "none" else "библиотека запущена без программы, которой она нужна" if rep.get("stop") != "time"
                                           else "работала дольше отведённого времени, видно только начало"))
            how = STOPS.get(rep["stop"], "остановлена") if c != "none" or rep["stop"] == "break" else "не смогла заработать на поддельном ПК"
            emit(f"Программа {how} ({rep.get('sec', 0):.0f} с, обращений к Windows: {rep.get('calls', 0)}).")
            if rep.get("error"):
                emit("  причина: " + rep["error"])
            elif c == "none" and kind == "exe" and needs.missing(p):
                lost = needs.missing(p)
                case.lost = lost if not depth else getattr(case, "lost", None)
                emit("  " + needs.explain(lost))
                cov.why[-1] = f"{name}: не хватает библиотеки {lost[0]}"
            elif c == "none":
                emit("  код: " + " ".join(x for x in (f"{int(rep.get('exit') or 0):#x}", rep.get("reason", ""), rep.get("detail", "")) if x))
        if todo and not stopped():
            for p, name, _ in todo[:30]:                   # до запуска не дошло, но узнать знакомое можно и так
                try:
                    judge.glance(case, p, name, False)
                except OSError:
                    pass
            cov.miss("part", "внутри больше программ, чем проверяется за раз")
            emit("\nВнутри оказалось больше программ, чем Mirage проверяет за раз. Остальные не проверены.")
    if stopped():
        return 4, ["unknown", "Остановлено"], None
    code, v, d = judge.conclude(case, cov, emit, time.time() - t0)
    if getattr(case, "lost", None) and v[0] == "unknown":
        v, d["lost"] = ["unknown", "Не запустится: нет " + case.lost[0]], case.lost
    return code, v, d


def electron(case, path, signed, kids, emit, stopped, cov):
    """У программы на Electron сам .exe — это браузер. Её код лежит рядом, в resources\\app.asar: без него проверка ничего бы не значила."""
    box_ = os.path.join(os.path.dirname(path), "resources")
    pack, folder = os.path.join(box_, "app.asar"), os.path.join(box_, "app")
    cov_ = "static"
    try:
        if os.path.isfile(pack):
            live.stage("code")
            emit("Программа сделана на Electron: сам файл — это браузер, а её код лежит рядом, в resources\\app.asar. Читаю и его.")
            if os.path.getsize(pack) > MAX_SAMPLE:
                emit("Файл с кодом больше 300 МБ, такие Mirage не берёт.")
                cov.miss("part", "код программы не прочитан: он больше 300 МБ")
                return
            _, files, _, notes = unpack(pack, "app.asar", kids, stopped)
            for x in notes:
                if x in INSIDE:
                    emit(INSIDE[x])
                    cov_ = "part"
                if x == "av":
                    case.add("AV_TOOK", "app.asar")
        elif os.path.isfile(os.path.join(folder, "package.json")):
            emit("Программа сделана на Electron: сам файл — это браузер, а её код лежит рядом, в папке resources\\app. Читаю и его.")
            files, data, left = [], {True: [], False: []}, 100 << 20
            for b, ds, fs in os.walk(folder):
                ds[:] = [d for d in ds if not os.path.islink(os.path.join(b, d)) and not os.path.isjunction(os.path.join(b, d))]
                for f in fs:
                    q = os.path.join(b, f)
                    if not f.lower().endswith((".js", ".cjs", ".mjs", ".html", ".jsc")) or os.path.islink(q):
                        continue
                    left -= os.path.getsize(q)
                    if left < 0 or stopped():
                        cov_ = "part"
                        break
                    with open(q, "rb") as h:
                        data["node_modules" not in q[len(folder):]].append(h.read())
            for own, name in ((True, "entry.bin"), (False, "modules.bin")):
                if data[own]:
                    files.append(os.path.join(tempfile.mkdtemp(dir=kids), name))
                    with open(files[-1], "wb") as h:
                        h.write(b"\n".join(data[own]))
        else:
            return
        own = [f for f in files if os.path.basename(f) == "entry.bin"]
        for f in files:
            n = os.path.basename(f)
            if n.startswith("bin_"):
                judge.glance(case, f, n[4:], False)
                continue
            with open(f, "rb") as h:
                if judge.electron_code(case, h.read(), n, f in own, signed):
                    emit("Код программы нарочно запутан, прочитать его целиком нельзя. Так прячут и вирусы, и обычный платный код.")
                    case.add("PACKED", "код запутан")
                    cov_ = "part"
        emit("Код программы прочитан, знакомое вирусное в нём искал." if own else "Сам код программы достать не получилось.")
        if not own:
            cov.miss("part", "код самой программы достать не получилось")
        else:
            cov.miss(cov_, "код самой программы прочитан, но не выполнялся: программы на Electron на поддельном ПК до него не доходят")
            if cov_ == "part":
                cov.miss("part", "часть кода программы прочитать не вышло")
    except OSError as e:
        emit(f"Код программы не прочитался: {e}")
        cov.miss("part", "код самой программы не прочитался")


def job(mode, target, emit, stopped, details, progress=lambda s: None):
    """Запуск из окна ScanHub. → (код, вердикт, находки для карантина)"""
    if mode == "update":
        install(emit)
        return 0, ["clean", "Эмулятор скачан"], []
    if not installed():                                    # первая проверка сама докачивает эмулятор, а не пропускает полигон молча
        progress("скачиваю эмулятор (~8 МБ, один раз)")
        live.stage("get")
        emit("Эмулятор ещё не скачан, скачиваю (~8 МБ, один раз).")
        try:
            install(emit)
        except Exception as e:
            emit(f"[ScanHub] ошибка: {e}")
            return 3, ["error", "Эмулятор не скачался, проверь интернет"], []
    files = [target]
    if os.path.isdir(target):
        files = pick(target)
        if not files:
            emit("В папке нет программ без подписи и скриптов: Mirage тут нечего проверять.")
            return 0, ["clean", "Нечего проверять"], []
        emit(f"Программ без подписи и скриптов проверю: {len(files)}. Остальные файлы папки проверяют другие сканеры.")
    calls = starts.read(target) if os.path.isfile(target) else {}
    if calls:                                              # батник: сам он бывает безобидным, а вирус лежит рядом
        own = [f["path"] for f in calls["files"] if not f["by"] and f["path"].lower().endswith(RUNS)]
        files += own[:4]
        emit("Батник запускает: " + starts.names(calls) + "." + (" Проверю и эти файлы: " + ", ".join(os.path.basename(f) for f in own[:4]) + "." if own else ""))
    res, found = [], []
    live.tell(count=len(files))
    for i, f in enumerate(files):
        live.tell(done=i)
        if stopped():
            break
        if i:
            emit("\n" + "─" * 30)
        step = f"файл {i + 1} из {len(files)}, " if len(files) > 1 else ""
        code, v, d = analyze(f, emit, stopped, mode == "deep", lambda s: progress(step + s))
        res.append((code, v))
        if d:
            details.append({"file": f, "name": os.path.basename(f), "level": v[0], **d})
            top = [a for a in d["acts"] if a["kind"] == "decisive"]
            if v[0] == "threat" and not any(a["code"] == "SIG_TRUSTED" for a in d["acts"]):
                found.append({"path": f, "name": (top or d["acts"])[0]["text"], "engine": "Mirage", "real": True, "sev": "threat"})
    if not res or stopped():
        return 4, ["unknown", "Остановлено"], []
    order = {"threat": 0, "suspicious": 1, "error": 2, "unknown": 3, "clean": 4}
    code, v = min(res, key=lambda r: order[r[1][0]])
    if calls and details:
        details[0]["launch"] = brief(calls)
        left = [n for n in calls["tools"] + calls["missing"] + [os.path.basename(f["path"]) for f in calls["files"] if f["path"] not in files]]
        if left and v[0] == "clean":
            emit(f"\n{starts.NOTE}: {', '.join(left)}. На поддельном ПК этого нет, поэтому о самой программе Mirage ничего не знает.")
            code, v = 5, ["unknown", "Проверен только сам батник"]
            details[0]["level"] = "unknown"
    return code, v, found


def brief(calls):
    """Что запускает батник — коротко, для окна и ИИ."""
    return {"files": [os.path.basename(f["path"]) for f in calls["files"]], "tools": calls["tools"], "missing": calls["missing"], "folder": calls["folder"]}


def pick(folder, most=5):
    """Из папки берём программы без подписи и скрипты, до 5 штук, сначала свежие: на каждую уходит до минуты."""
    import system
    out = []
    for b, dirs, fs in os.walk(folder):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(b, d))]
        out += [os.path.join(b, f) for f in fs if f.lower().endswith((".exe", ".scr", ".com", ".lnk", ".msi", ".docm", ".xlsm") + judge.SCRIPTS)]
        if len(out) > 400:
            break

    def when(p):
        try:
            return -os.path.getmtime(p)
        except OSError:
            return 0
    out = sorted(out, key=when)[:60]
    sigs = system.signatures([p for p in out if not p.lower().endswith(judge.SCRIPTS + (".lnk", ".docm", ".xlsm"))])
    return [p for p in out if sigs.get(p, {}).get("status") != "Valid"][:most]


RUNS = (".exe", ".scr", ".com", ".lnk", ".msi", ".docm", ".xlsm") + judge.SCRIPTS


def choose(suspects, fresh=(), most=6, days=14, stopped=lambda: False):
    """Что отдать полигону в глубокой проверке: сначала файлы, которые уже насторожили другие сканеры, потом свежие
    программы без подписи. Подписанные издателем не берём: на каждую программу уходит до пары минут.
    → (файлы, подозрительные, которые не вошли)"""
    edge = time.time() - days * 86400

    def sort(paths, ends, since=0):
        """Обычные файлы нужных видов без повторов, сначала новые."""
        out = {}
        for p in paths:
            try:
                st = os.stat(p)
            except (OSError, ValueError):
                continue
            born = max(st.st_mtime, st.st_ctime)               # время изменения у скачанного файла бывает старым
            if p.lower().endswith(ends) and stat.S_ISREG(st.st_mode) and 0 < st.st_size <= MAX_SAMPLE and born > since:
                out.setdefault(os.path.normcase(os.path.abspath(p)), (born, p))
        return {k: p for k, (_, p) in sorted(out.items(), key=lambda x: -x[1][0])}

    def unsigned(paths, need):
        """Подписи — частями: можно остановить, и десятки подписанных обновлений не вытесняют незнакомый файл."""
        out = []
        for i in range(0, min(len(paths), 600), 60):
            if stopped() or len(out) >= need:
                break
            part = paths[i:i + 60]
            sigs = system.signatures(part)
            out += [p for p in part if (sigs.get(p) or {}).get("status") != "Valid"]
        return out
    first = sort(suspects, RUNS)
    new = sort(fresh, (".exe", ".scr", ".com", ".msi"), edge)
    bad = unsigned(list(first.values()), most + 20)
    more = unsigned([p for k, p in new.items() if k not in first], most - len(bad)) if len(bad) < most else []
    return (bad + more)[:most], bad[most:]


KIDS = 1500 << 20                                         # сколько всего распаковываем за одну проверку


def _size(folder):
    return sum(os.path.getsize(os.path.join(b, f)) for b, _, fs in os.walk(folder) for f in fs)


INSIDE = {"av": "Один из файлов внутри сразу забрал антивирус.", "password": "Часть содержимого закрыта паролем, внутрь не попасть.", "closed": "Содержимое не открылось: формат незнаком или файл повреждён.",
          "broken": "Содержимое прочиталось не до конца.", "many": "Внутри слишком много файлов, взял не все.",
          "hidden_args": "Команда в ярлыке спрятана за сотнями пробелов.", "minimized": "Ярлык открывает окно свёрнутым, чтобы его не заметили."}


def unpack(path, name, dst, stopped=lambda: False, extra=None):
    """Вскрыть архив, образ, установщик, ярлык или документ в клетке. → (папка, файлы, команды, заметки)"""
    d = tempfile.mkdtemp(prefix="run_", dir=_base())
    into = tempfile.mkdtemp(dir=dst)
    try:
        out = os.path.join(d, "out")
        os.makedirs(out)
        src = os.path.join(d, "src")
        shutil.copyfile(path, src)
        with open(os.path.join(d, "job.json"), "w", encoding="utf-8") as f:
            json.dump({"file": src, "name": name, "out": out}, f)
        full = _full(stopped)
        box.low_dir(d, full)
        box.run([_python(), "-I", "-X", "utf8", os.path.join(HERE, "polygon_open.py"), os.path.join(d, "job.json")], d, box.clean_env(d), 60, stopped,
                (os.path.join(HERE, "polygon_open.py"),), full)
        idx = os.path.join(out, "~index.json")
        if os.path.isjunction(out) or os.path.islink(out):
            return into, [], [], ["closed"]
        if os.path.islink(idx) or not os.path.isfile(idx) or os.path.getsize(idx) > 4 << 20:
            return into, [], [], ["closed"]
        with open(idx, encoding="utf-8") as f:
            r = json.load(f)
        files, notes, left = [], [str(x)[:300] for x in r.get("notes", [])[:20]], min(700 << 20, KIDS - _size(dst))
        for n in r.get("files", [])[:300]:                # списку верим только на слово: берём обычные файлы из этой папки
            p = os.path.join(out, os.path.basename(str(n)))
            if os.path.isfile(p) and not os.path.islink(p):
                q = os.path.join(into, os.path.basename(p))
                left -= os.path.getsize(p)
                if left < 0:
                    notes.append("many")
                    break
                try:
                    shutil.copyfile(p, q)
                    with open(q, "rb") as f:
                        f.read(1)
                    files.append(q)
                except OSError as e:
                    notes.append("av" if getattr(e, "winerror", 0) in (225, 226) else "broken")
            elif not os.path.exists(p):
                notes.append("av")                         # распаковщик его сохранил, а файла уже нет
        cmds = [(str(c[0]), str(c[1])[:8000]) for c in r.get("commands", [])[:50] if isinstance(c, list) and len(c) == 2]
        if extra is not None and isinstance(r.get("apk"), dict):
            extra.update(r["apk"])
        return into, files, cmds, notes
    except (OSError, ValueError, TypeError, AttributeError):
        return into, [], [], ["closed"]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _python():
    return os.path.join(os.path.dirname(sys.executable), "python.exe") if sys.executable.lower().endswith("pythonw.exe") else sys.executable


def inside(case, path, name, depth, kids, emit, stopped=lambda: False):
    """Что проверять внутри: сначала ярлыки и скрипты, потом программы, потом вложенные архивы, библиотеки последними."""
    app = {}
    _, files, cmds, notes = unpack(path, name, kids, stopped, app)
    if "av" in notes:
        case.add("AV_TOOK", name)
    for n in notes:
        if n in INSIDE:
            emit(INSIDE[n])
    if app:
        judge.android(case, app, emit)
        for f in files:                                    # код приложения: ищем знакомых вирусов и наборы для кражи
            with open(f, "rb") as h:
                data = h.read()
            judge.yara_hits(case, data, os.path.basename(f), "YARA_FILE", False)
            judge.kit_hits(case, data, False)
        emit(f"Код приложения сверил с образцами вирусов, частей: {len(files)}.")
        return [], bool(files), any(n in ("closed", "broken", "many") for n in notes)
    judge.contents(case, name, cmds, notes, depth, emit)
    rank = {"link": 0, "script": 1, "exe": 2, "zip": 3, "dll": 4}
    count, todo = {}, []
    for f in sorted(files, key=lambda f: os.path.basename(f).lower()):
        k = judge.kind_of(f)[0]
        if k in rank:                                      # по очереди от каждого вида: пять пустых скриптов не должны заслонить программу
            count[k] = count.get(k, -1) + 1
            todo.append((count[k] * 4 + rank[k] if k != "dll" else 9999, rank[k], f))
    todo = [(r, _, f) for _, r, f in sorted(todo)]
    progs = [f for r, _, f in todo if r < 4]
    for kind, cmd in cmds:                                 # ярлык говорит, какую функцию библиотеки вызвать
        m = re.search(r"([^\\/\"\s,]+\.\w{2,4})\"?\s*,\s*(#?\w{1,80})", cmd) if kind == "link" and "rundll32" in cmd.lower() else None
        if m:
            case.entry[m[1].lower()] = m[2]
    # библиотеки проверяем сами по себе, только если программ нет: иначе они нужны программе как соседи
    own = [f for _, _, f in todo if f.lower().endswith(".msi.dll")]      # помощники самого установщика: рядом с программой их не кладут
    exes = [f for r, _, f in todo if r == 2]
    pick = progs if exes else [f for _, _, f in todo if f not in own]
    for f in own[:40]:
        judge.glance(case, f, os.path.basename(f), False)
    dlls = [f for r, _, f in todo if r == 4 and f not in own] if exes else []
    if dlls:
        signed = system.signatures([f for r, _, f in todo if r == 2][:20])
        beside = any(x.get("status") == "Valid" for x in signed.values())
        for f in dlls[:40]:
            if not judge.glance(case, f, os.path.basename(f), beside):
                case.loose.update(progs)                   # рядом чужая библиотека: подпись программы за неё не ручается
        rest = system.signatures(dlls[40:250])             # остальные программа тоже может загрузить
        if any(rest.get(f, {}).get("status") != "Valid" for f in dlls[40:250]):
            case.loose.update(progs)
    if pick:
        emit("Внутри: " + ", ".join(os.path.basename(f) for f in pick[:6]) + (f" и ещё {len(pick) - 6}" if len(pick) > 6 else ""))
    return pick, bool(cmds or own), any(n in ("password", "closed", "broken", "many") for n in notes)


if __name__ == "__main__":
    for one in sys.argv[1:]:
        print("=" * 60)
        print("ВЫВОД:", analyze(one)[1])
