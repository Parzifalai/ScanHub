"""Живой запуск в Песочнице Windows: настоящая чистая Windows в отдельном окне, которая стирается после проверки.

Внутри работает наблюдатель sandbox_watch.ps1: запоминает систему, запускает файл, следит за ним и записывает, что изменилось.
Здесь — запуск, ожидание и вывод. Всё, что пришло из Песочницы, считаем чужим: вирус мог подделать и отчёт, поэтому
его только читаем, с пределами размера, ничего оттуда не запускаем, а «плохого не увидел» безопасность не обещает.
Интернет и буфер обмена внутри выключены, папка с файлом видна только для чтения."""
import json
import os
import re
import shutil
import subprocess
import threading
import time
from xml.sax.saxutils import escape

import live
import polygon
import polygon_judge as judge
import quiet

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "data", "sandbox")
KINDS = (".exe", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta")
SECONDS, LONG = 90, 240
MAX_FILE, MAX_APP, BIG_APP, MAX_OUT = 2 << 30, 60 << 30, 3 << 30, 64 << 20
_one = threading.Lock()                                    # Windows держит только одну Песочницу
# хранилища-приманки: сколько разных прочитано, столько и улик
STORES = {r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data": "пароли Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data\Local State": "ключ паролей Chrome",
          r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Cookies": "входы на сайты Chrome",
          r"%APPDATA%\Mozilla\Firefox\Profiles\k2x9.default-release\logins.json": "пароли Firefox", r"%APPDATA%\Mozilla\Firefox\Profiles\k2x9.default-release\key4.db": "ключ паролей Firefox",
          r"%APPDATA%\Electrum\wallets\default_wallet": "кошелёк Electrum", r"%APPDATA%\Exodus\exodus.wallet\seed.seco": "кошелёк Exodus",
          r"%APPDATA%\Telegram Desktop\tdata\key_datas": "вход в Telegram", r"%APPDATA%\FileZilla\recentservers.xml": "пароли FileZilla"}


def _exe(name):
    p = shutil.which(name)
    if p:
        return p
    for d in (os.path.expandvars(r"%SystemRoot%\Sysnative"), os.path.expandvars(r"%SystemRoot%\System32")):
        if os.path.isfile(os.path.join(d, name)):
            return os.path.join(d, name)
    return None


def why_not():
    """Почему Песочницы нет — словами для человека; пусто, если всё готово."""
    if _exe("WindowsSandbox.exe") or _exe("wsb.exe"):
        return ""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            home = str(winreg.QueryValueEx(k, "EditionID")[0]).lower().startswith("core")
    except OSError:
        home = False
    return ("В Windows Home Песочницы нет, она есть в Pro. Здесь поможет «Полигон»." if home else
            "Песочница выключена. Включить: «Компоненты Windows» → «Песочница Windows», потом перезагрузить компьютер.")


def can(path):
    return os.path.isfile(path) and path.lower().endswith(KINDS)


def app_folder(path, info=None):
    """Папка программы, если ей нужны соседние файлы. Общие папки (Загрузки, Рабочий стол, корень диска) внутрь не показываем."""
    d = os.path.dirname(os.path.abspath(path))
    home = os.path.expanduser("~")
    if len(d) <= 3 or os.path.dirname(d) == d or os.path.normcase(os.path.dirname(d)) == os.path.normcase(home) or os.path.normcase(d) == os.path.normcase(home):
        return None
    if re.search(r"(?i)\\(?:downloads|desktop|documents|загрузки|рабочий стол|документы|temp|tmp)$", d) or os.path.normcase(d).startswith(os.path.normcase(os.path.expandvars("%SystemRoot%"))):
        return None
    try:
        near = [e.name.lower() for e in os.scandir(d)]
    except OSError:
        return None
    if not any(n.endswith((".dll", ".pak", ".asar", ".pyd")) or n in ("resources", "bin", "lib", "_internal") for n in near):
        return None
    size = n = 0
    for b, ds, fs in os.walk(d):
        ds[:] = [x for x in ds if not os.path.islink(os.path.join(b, x)) and not os.path.isjunction(os.path.join(b, x))]
        for f in fs:
            try:
                size += os.path.getsize(os.path.join(b, f))
            except OSError:
                pass
            n += 1
            if size > MAX_APP or n > 30000:
                return None
    if info is not None:
        info["size"] = size
    return d


def config(d, app):
    m = lambda h, s, ro: f"<MappedFolder><HostFolder>{escape(h)}</HostFolder><SandboxFolder>{s}</SandboxFolder><ReadOnly>{ro}</ReadOnly></MappedFolder>"
    return ("<Configuration><VGpu>Disable</VGpu><Networking>Disable</Networking><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput>"
            "<ClipboardRedirection>Disable</ClipboardRedirection><PrinterRedirection>Disable</PrinterRedirection><ProtectedClient>Enable</ProtectedClient><MappedFolders>"
            + m(os.path.join(d, "in"), r"C:\scanhub_in", "true") + m(os.path.join(d, "out"), r"C:\scanhub_out", "false")
            + (m(app, r"C:\scanhub_app", "true") if app else "")
            + r"</MappedFolders><LogonCommand><Command>powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\scanhub_in\watch.ps1</Command></LogonCommand></Configuration>")


def _wsb(*a, timeout=60):
    r = subprocess.run([_exe("wsb.exe"), *a, "--raw"], capture_output=True, timeout=timeout, creationflags=0x08000000, stdin=subprocess.DEVNULL)
    t = r.stdout.decode("utf-8", "replace").strip()
    try:
        return r.returncode, json.loads(t) if t else {}
    except ValueError:
        return r.returncode, {}


def busy():
    if _exe("wsb.exe"):
        try:
            return bool(_wsb("list")[1].get("WindowsSandboxEnvironments"))
        except (OSError, subprocess.SubprocessError):
            return False
    return False


def aside(done, again=False):
    """Окно Песочницы уводим назад и возвращаем человеку его окно: пока Песочница впереди, программа внутри может дёргать настоящую мышь.
    Пока Windows внутри загружается, окно само выскакивает вперёд, поэтому уводим его снова (again). Потом не трогаем: человек мог открыть его сам."""
    import ctypes
    from ctypes import wintypes as w
    u, k = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
    u.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    u.IsWindowVisible.argtypes, u.ShowWindow.argtypes = [w.HWND], [w.HWND, ctypes.c_int]
    u.SetWindowPos.argtypes = [w.HWND, w.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.UINT]
    k.OpenProcess.restype, k.OpenProcess.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.DWORD]
    k.QueryFullProcessImageNameW.argtypes, k.CloseHandle.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)], [w.HANDLE]
    kind, found = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM), []
    u.EnumWindows.argtypes = [kind, w.LPARAM]
    u.GetForegroundWindow.restype = w.HWND
    front = u.GetForegroundWindow()

    def each(h, _):
        if h in done and not (again and h == front) or not u.IsWindowVisible(h):
            return True
        pid, size, name = w.DWORD(), w.DWORD(600), ctypes.create_unicode_buffer(600)
        u.GetWindowThreadProcessId(h, ctypes.byref(pid))
        p = k.OpenProcess(0x1000, False, pid.value)
        if p:
            if k.QueryFullProcessImageNameW(p, 0, name, ctypes.byref(size)) and os.path.basename(name.value).lower() in ("windowssandboxremotesession.exe", "windowssandboxclient.exe"):
                found.append(h)
            k.CloseHandle(p)
        return True
    u.EnumWindows(kind(each), 0)
    for h in found:
        done.add(h)
        u.ShowWindow(h, 6)                                 # свернуть: Windows сама вернёт вперёд прежнее окно
        u.ShowWindow(h, 4)                                 # и развернуть, не делая активным: свёрнутая Песочница перестаёт рисовать экран
        u.SetWindowPos(h, 1, 0, 0, 0, 0, 0x13)             # позади остальных окон, размер и место прежние


class Box:
    """Одна Песочница: открыть и закрыть. Чужую, открытую человеком, не трогаем."""

    def __init__(self, xml, d):
        self.id = self.proc = None
        if _exe("wsb.exe"):
            code, r = _wsb("start", "-c", xml, timeout=180)
            self.id = r.get("Id") or r.get("id")
            if code or not self.id:
                raise RuntimeError(f"Песочница не открылась (код {code & 0xFFFFFFFF:#x})")
            self.view = subprocess.Popen([_exe("wsb.exe"), "connect", "--id", self.id], creationflags=0x08000000, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:                                              # до Windows 11 24H2 команд нет: открываем файлом настроек
            p = os.path.join(d, "box.wsb")
            with open(p, "w", encoding="utf-8") as f:
                f.write(xml)
            self.proc = subprocess.Popen([_exe("WindowsSandbox.exe"), p])

    def alive(self):
        if self.proc:
            return self.proc.poll() is None
        try:
            return any((e.get("Id") or e.get("id")) == self.id for e in _wsb("list")[1].get("WindowsSandboxEnvironments") or [])
        except (OSError, subprocess.SubprocessError):
            return True

    def close(self):
        try:
            if self.id:
                _wsb("stop", "--id", self.id, timeout=90)
            elif self.proc and self.proc.poll() is None:
                quiet.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"])
        except (OSError, subprocess.SubprocessError):
            pass


def _read(d, name, limit):
    """Файл из Песочницы: только обычный, не ссылка (иначе вирус подсунул бы нам чужой путь), и не больше предела."""
    p = os.path.join(d, "out", name)
    try:
        st = os.lstat(p)
        if st.st_file_attributes & 0x400 or not 0 < st.st_size <= limit:
            return None
        with open(p, "rb") as f:
            return f.read(limit)
    except OSError:
        return None


def _json(d, name, limit=8 << 20):
    try:
        r = json.loads(_read(d, name, limit) or b"null")
        return r if isinstance(r, dict) else None
    except (ValueError, RecursionError):
        return None


def _swollen(d):
    """Вирус может забивать общую папку: она лежит на настоящем диске."""
    size = n = 0
    try:
        for e in os.scandir(os.path.join(d, "out")):
            size += e.stat(follow_symlinks=False).st_size
            n += 1
    except OSError:
        return False
    return size > MAX_OUT or n > 200


def _s(x, n=300):
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", " ", str(x))[:n]


def _l(r, k):
    return r[k] if isinstance(r.get(k), list) else []


def _n(r, k):
    v = r.get(k)
    return max(0, min(int(v), 86400)) if isinstance(v, (int, float)) and v == v and abs(v) < 1e9 else 0


def _rows(r, key, width, most=200):
    out = []
    for x in _l(r, key)[:most]:
        if isinstance(x, list) and len(x) >= width:
            out.append([_s(v, 900) for v in x])
    return out


NOISE_SVC = re.compile(r"(?i)^(?:\\\?\?\\)?\"?(?:%systemroot%|c:\\windows|\\systemroot|system32)\\")
NOISE_TASK = re.compile(r"(?i)^\\Microsoft\\")
# обычный приём установщиков WiX: Windows Installer сам запускает их действия через rundll32 из своей папки. Дальнейшие команды судим как обычно
WIX = re.compile(r'(?i)^"?(?:c:\\windows\\\w+\\)?rundll32(?:\.exe)?"?\s+"c:\\windows\\installer\\msi[0-9a-f]+\.tmp",zzzzinvokemanagedcustomactionoutofproc\s')
SHOWN = {"decisive": 0, "core": 1, "mod": 2, "neg": 3}


def assess(case, r):
    """Отчёт наблюдателя → поступки. Правила те же, что у «Полигона»."""
    cmds = _rows(r, "procs", 2)
    for i, (path, cmd, *_) in enumerate(cmds):
        case.runs.append(cmd or path)
        if i and not WIX.match(cmd):                       # первая строка — сам файл, его запустили мы
            judge.judge_command(case, cmd or path)
    hurt = _rows(r, "hurt", 2)
    if len(hurt) >= 5:
        case.add("RANSOM", f"документов испорчено: {len(hurt)} из {_s(r.get('docs'), 5)}")
    elif len(hurt) >= 2:
        case.add("DAMAGE_MANY", ", ".join(os.path.basename(x[0]) for x in hurt))
    elif hurt:
        case.add("DAMAGE", os.path.basename(hurt[0][0]))
    tails = {os.path.basename(k).lower(): v for k, v in STORES.items()}
    got = {tails.get(p[0].rsplit("\\", 1)[-1].lower()) for p in (str(x).split("|") for x in _l(r, "reads")[:200]) if len(p) == 3 and p[2] == "1"} - {None}
    if len({g.split()[-1] for g in got}) >= 2:
        case.add("STEAL", ", ".join(sorted(got)))
    elif got:
        case.add("STEAL_ONE", ", ".join(sorted(got)))
    for k, v, _ in _rows(r, "run", 3) + _rows(r, "guard", 3):
        key, _, val = k.partition("|")
        judge.judge_registry(case, key.replace("HKEY_LOCAL_MACHINE", r"\Registry\Machine").replace("HKEY_CURRENT_USER", r"\Registry\User\S-1"), val, v)
    for k, v, _ in _rows(r, "startup", 3):
        case.add("AUTORUN", k)
    for k, v, how in _rows(r, "service", 3):
        if not NOISE_SVC.match(v):
            case.add("AUTORUN_ODD" if judge.ODD_RE.search(v) else "SERVICE", f"{k}: {v}")
    for k, v, how in _rows(r, "task", 3):
        if not NOISE_TASK.match(k):
            case.add("AUTORUN_ODD" if judge.ODD_RE.search(v) else "AUTORUN", f"{k}: {v}")
    for k, v, how in _rows(r, "cert", 3):
        case.add("ROOT_CERT", v)
    if r.get("hosts") is True:
        case.add("HOSTS", "файл hosts изменён")
    names = {}
    for p, *_ in _rows(r, "born", 2):
        names.setdefault(os.path.basename(p).lower(), set()).add(os.path.dirname(p).lower())
    for n, where in names.items():
        if len(where) >= 2 and re.search(r"(?i)\.(?:txt|html?|hta|url)$", n):
            case.add("NOTE", n)
    case.net = [_s(x, 120) for x in _l(r, "dns")[:20] if isinstance(x, str) and x.lower() not in ("wpad", "localhost")]


def conclude(case, r, emit):
    level, score = case.verdict()
    rows = [{"code": c, "kind": case.info(c)[1], "text": case.info(c)[3], "why": case.acts[c], "attack": case.info(c)[4]}
            for c in sorted(case.acts, key=lambda c: (SHOWN[case.info(c)[1]], -case.info(c)[0]))]
    ran, sec = len(_rows(r, "procs", 2)), _n(r, "sec")
    drop = _rows(r, "drop", 3)
    facts = {"processes": ran, "sec": sec, "ended": _s(r.get("ended"), 10), "drop": [[x[0], x[2]] for x in drop[:30]], "windows": [_s(x, 120) for x in _l(r, "windows")[:6]],
             "autorun": [x[0].rsplit("|", 1)[-1] for x in _rows(r, "run", 3)][:10], "service": [x[0] for x in _rows(r, "service", 3) if not NOISE_SVC.match(x[1])][:10],
             "blind": r.get("audit") is False, "offline": bool(case.net),
             "cmds": [x[1] or x[0] for x in _rows(r, "procs", 2)][:25]}
    emit("\nЧто сделал файл:")
    for x in rows:
        if x["kind"] != "neg" and x["code"] != "UNSIGNED":
            emit({"decisive": "  ✗ ", "core": "  ! "}.get(x["kind"], "  · ") + x["text"] + (f" ({'; '.join(x['why'][:2])})" if x["why"] else ""))
    emit(f"  запустил процессов: {ran}, работал {sec} с")
    if drop:
        emit(f"  положил программ и библиотек: {len(drop)}")
        for x in drop[:8]:
            emit("    " + x[0])
    if facts["windows"]:
        emit("  показал окна: " + ", ".join(facts["windows"]))
    if case.net:
        emit("  пытался выйти в интернет: " + ", ".join(case.net[:8]))
    if level == "threat":
        out = 1, ["threat", "Опасно"]
    elif level == "suspicious":
        out = 2, ["suspicious", "Подозрительно"]
    elif r.get("error") or not ran:
        out = 5, ["unknown", "Не удалось запустить"]
        emit("\nФайл в Песочнице не запустился" + (f": {_s(r['error'])}" if r.get("error") else "") + ". О нём ничего не известно.")
    else:
        out = 0, ["clean", "Плохого не увидел"]
        if facts["blind"]:
            emit("\nСлежка за паролями-приманками в этот раз не сработала, поэтому про них ничего сказать нельзя.")
        if case.net:
            emit("\nФайлу не хватило интернета: он мог показать не всё, что умеет.")
        emit("\nПлохого не увидел. Это не обещание, что файл безопасен: хитрый вирус узнаёт Песочницу и притворяется обычной программой, а интернета внутри нет.")
    return *out, {"acts": rows, "net": case.net, "facts": facts, "score": score}


def job(target, emit, stopped, details, long=False):
    """Проверка из окна ScanHub. → (код, вердикт, находки для карантина)"""
    why = why_not()
    if why:
        emit(why)
        return 3, ["error", "Песочницы нет"], []
    if not can(target):
        emit("В Песочнице запускаются программы, установщики и скрипты. Архив сначала распакуй, документы проверяют другие сканеры.")
        return 3, ["error", "Такие файлы не запускаются"], []
    if os.path.getsize(target) > MAX_FILE:
        emit("Файл больше 2 ГБ, в Песочницу такие не берём.")
        return 3, ["error", "Файл слишком большой"], []
    if shutil.disk_usage(os.path.expandvars("%SystemDrive%") + "\\").free < 3 << 30:
        emit("На диске с Windows меньше 3 ГБ, Песочнице не хватит места.")
        return 3, ["error", "Мало места на диске"], []
    if not _one.acquire(blocking=False):
        emit("Другой файл уже проверяется в Песочнице. Дождись его.")
        return 3, ["error", "Песочница занята"], []
    box = None
    d = os.path.join(BASE, time.strftime("%Y%m%d-%H%M%S"))
    try:
        if busy():
            emit("Песочница уже открыта. Windows держит только одну: закрой её и запусти проверку ещё раз.")
            return 3, ["error", "Песочница уже открыта"], []
        shutil.rmtree(BASE, ignore_errors=True)            # прошлая проверка больше не нужна
        os.makedirs(os.path.join(d, "in"))
        os.makedirs(os.path.join(d, "out"))
        name, case = os.path.basename(target), judge.Case()
        live.stage("passport")
        judge.passport(case, target, name, emit)
        weigh = {}
        app = app_folder(target, weigh)
        big = weigh.get("size", 0) > BIG_APP               # игры на десятки гигабайт: крупные данные внутрь не копируем, а даём читать с диска
        if app:
            emit("Папка программы большая: в Песочницу копирую её программы и мелкие файлы, а крупные данные она прочитает с диска. Изменить их она не сможет." if big else
                 "Программе нужны файлы рядом, поэтому в Песочницу копирую всю её папку.")
        else:
            shutil.copyfile(target, os.path.join(d, "in", "sample.bin"))
        shutil.copyfile(os.path.join(HERE, "sandbox_watch.ps1"), os.path.join(d, "in", "watch.ps1"))
        args = polygon.silent_args(target) if target.lower().endswith(".exe") else ""
        with open(os.path.join(d, "in", "job.json"), "w", encoding="utf-8") as f:
            json.dump({"name": name, "args": args, "seconds": LONG if long else SECONDS, "link": big, "stores": list(STORES)}, f, ensure_ascii=False)
        live.stage("open", run=os.path.basename(d))
        emit("Открываю чистую Windows. Её окно уйдёт на задний план: ничего в нём не нажимай, ScanHub закроет его сам.")
        box = Box(config(d, app), d)
        r = _follow(d, box, emit, stopped, LONG if long else SECONDS)
        if isinstance(r, tuple):
            return r
        assess(case, r)
        code, v, info = conclude(case, r, emit)
        shot = _read(d, "screen.jpg", 4 << 20)
        info["shot"] = bool(shot and shot[:3] == b"\xff\xd8\xff")
        details.append({"file": target, "name": name, "level": v[0], **info})
        found = []
        if v[0] == "threat" and "SIG_TRUSTED" not in case.acts:
            found.append({"path": target, "name": info["acts"][0]["text"], "engine": "Песочница", "real": True, "sev": "threat"})
        return code, v, found
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        emit(f"[ScanHub] ошибка: {e}")
        return 3, ["error", "Песочница не открылась"], []
    finally:
        if box:
            live.stage("close")
            box.close()
        shutil.rmtree(os.path.join(d, "in"), ignore_errors=True)
        _one.release()


def _follow(d, box, emit, stopped, limit):
    t0, last, seen, told, moved = time.time(), "", 0, False, set()
    while True:
        if stopped():
            return 4, ["unknown", "Остановлено"], []
        if time.time() - t0 < 90 and last not in ("run", "judge", "done"):
            try:
                aside(moved, True)
            except (OSError, AttributeError):
                pass
        st = _json(d, "state.json", 1 << 20) or {}
        stage = st.get("stage") if isinstance(st.get("stage"), str) else None
        if stage != last and stage in ("prepare", "copy", "run", "judge", "done"):
            last, seen = stage, time.time()
            live.stage({"prepare": "prepare", "copy": "prepare", "done": "judge"}.get(stage, stage))
            emit({"prepare": "Windows открылась. Раскладываю приманки: ненастоящие документы, пароли и кошельки.", "copy": "Копирую программу.",
                  "run": "Файл запущен, слежу.", "judge": "Сравниваю Windows до и после.", "done": "Отчёт готов."}[stage])
        if stage == "run":
            seen = time.time() if st.get("at") != told else seen
            told = st.get("at")
            live.tell(until=time.time() + max(0, limit - _n(st, "sec")), after=15, sec=_n(st, "sec"), limit=limit, alive=_n(st, "alive"), names=[_s(x, 60) for x in _l(st, "names")[:8]],
                      windows=[_s(x, 80) for x in _l(st, "windows")[:4]], shot=os.path.isfile(os.path.join(d, "out", "screen.jpg")))
        if stage == "done":
            r = _json(d, "result.json")
            if r:
                return r
        wait = 180 if not last else 90 if last == "run" else 240
        if time.time() - (seen or t0) > wait or time.time() - t0 > limit + 700:
            if last in ("run", "judge"):
                emit("Наблюдатель внутри замолчал: файл мог его закрыть или сломать саму Windows. Обычные программы так не делают.")
                return 2, ["suspicious", "Сломал наблюдение"], []
            emit("Песочница открылась, но проверка внутри не началась." if box.alive() else "Окно Песочницы закрыто до конца проверки.")
            return 3, ["error", "Проверка не началась"], []
        if time.time() - t0 > 20 and int(time.time()) % 5 == 0 and not box.alive():
            emit("Окно Песочницы закрыто до конца проверки.")
            return 4, ["unknown", "Окно закрыто"], []
        if _swollen(d):
            emit("Файл начал забивать общую папку, поэтому Песочницу закрываю.")
            return 2, ["suspicious", "Забивал диск"], []
        time.sleep(1)


def shot(run):
    """Последний снимок экрана Песочницы, для окна ScanHub. Хранится до следующего запуска."""
    if not re.fullmatch(r"\d{8}-\d{6}", str(run)):
        return None
    b = _read(os.path.join(BASE, run), "screen.jpg", 4 << 20)
    return b if b and b[:3] == b"\xff\xd8\xff" else None
