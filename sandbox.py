"""Живой запуск в Песочнице Windows: настоящая чистая Windows в отдельном окне, которая стирается после проверки.

Внутри работает наблюдатель sandbox_watch.ps1: запоминает систему, запускает файл, следит за ним и записывает, что изменилось.
Здесь — запуск, ожидание и вывод. Всё, что пришло из Sandbox, считаем чужим: вирус мог подделать и отчёт, поэтому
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
import needs
import starts
import polygon
import polygon_judge as judge
import quiet
import sound

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "data", "sandbox")
KINDS = (".exe", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta")
SECONDS, LONG = 90, 240
MAX_FILE, MAX_APP, BIG_APP, MAX_OUT = 2 << 30, 60 << 30, 800 << 20, 64 << 20
CODE = (".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".lnk")          # это внутрь всегда копией, а не ссылкой
UNINSTALL = re.compile(r"(?i)^unins\d{3}\.exe$")          # удалятор Inno Setup: ему нужны только свои файлы, а не вся игра
_one = threading.Lock()                                    # Windows держит только одну Песочницу
# хранилища-приманки: сколько разных прочитано, столько и улик
STORES = {r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data": "пароли Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data\Local State": "ключ паролей Chrome",
          r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Cookies": "входы на сайты Chrome",
          r"%APPDATA%\Mozilla\Firefox\Profiles\k2x9.default-release\logins.json": "пароли Firefox", r"%APPDATA%\Mozilla\Firefox\Profiles\k2x9.default-release\key4.db": "ключ паролей Firefox",
          r"%APPDATA%\Electrum\wallets\default_wallet": "кошелёк Electrum", r"%APPDATA%\Exodus\exodus.wallet\seed.seco": "кошелёк Exodus",
          r"%APPDATA%\Telegram Desktop\tdata\key_datas": "вход в Telegram", r"%APPDATA%\FileZilla\recentservers.xml": "пароли FileZilla"}


# окна согласия: эти кнопки наблюдатель нажимает сам, но только внутри Песочницы и без мыши. Порядок — важность
PRESS = {"go": ["принимаю", "принять", "я принимаю", "согласен", "я согласен", "соглашаюсь", "принять и продолжить", "принять и установить", "i accept", "accept", "i agree", "agree",
                "agree and install", "accept and continue", "accept and install", "accept all", "разрешить", "allow", "далее", "next", "продолжить", "continue", "установить", "install",
                "запустить", "run", "начать", "start", "старт", "да", "yes", "ок", "ok", "понятно", "got it", "готово", "finish", "завершить"],
         "agree": ["принима", "принять", "соглас", "accept", "agree"], "no": ["не принима", "не соглас", "not accept", "not agree", "disagree", "don't", "отказ"]}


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
    return ("В Windows Home Sandbox не работает, нужна Pro. Здесь поможет Mirage." if home else
            "Sandbox выключен. Включить: «Компоненты Windows» → «Песочница Windows», потом перезагрузить компьютер.")


def can(path):
    return os.path.isfile(path) and path.lower().endswith(KINDS)


def app_folder(path, info=None, need=False):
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
    stem = os.path.splitext(os.path.basename(path))[0].lower()             # у игр на Unreal рядом с маленьким запускающим файлом лежат папки Engine и имя_игры
    if not need and not any(n.endswith((".dll", ".pak", ".asar", ".pyd", ".pck")) or n in ("resources", "bin", "lib", "_internal", "engine", stem, stem + "_data") for n in near):
        return None
    size, n, files = 0, 0, []
    for b, ds, fs in os.walk(d):
        ds[:] = [x for x in ds if not os.path.islink(os.path.join(b, x)) and not os.path.isjunction(os.path.join(b, x))]
        for f in fs:
            try:
                z = os.path.getsize(os.path.join(b, f))
                size += z
                files.append((os.path.relpath(os.path.join(b, f), d), z))
            except OSError:
                pass
            n += 1
            if size > MAX_APP or n > 30000:
                return None
    if info is not None:
        info["size"], info["files"] = size, files
    return d


def share(files, room=None):
    """Большую папку внутрь целиком не копируем: с медленного диска это минуты. Копируем программы и мелкие файлы, пока влезают в room,
    остальное — ссылками на папку только для чтения. → (предел размера копии, [программы крупнее него], [ссылки], сколько байт копируем)"""
    room = room or BIG_APP
    code = lambda f: f.lower().endswith(CODE)
    for most in (32 << 20, 8 << 20, 1 << 20, 64 << 10, 4 << 10):
        if sum(z for f, z in files if z <= most and not code(f)) <= room:
            break
    return (most, [f for f, z in files if z > most and code(f)], [f for f, z in files if z > most and not code(f)],
            sum(z for f, z in files if z <= most or code(f)))


def config(d, app, data=None):
    m = lambda h, s, ro: f"<MappedFolder><HostFolder>{escape(h)}</HostFolder><SandboxFolder>{s}</SandboxFolder><ReadOnly>{ro}</ReadOnly></MappedFolder>"
    return ("<Configuration><VGpu>Disable</VGpu><Networking>Disable</Networking><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput>"
            "<ClipboardRedirection>Disable</ClipboardRedirection><PrinterRedirection>Disable</PrinterRedirection><ProtectedClient>Enable</ProtectedClient><MappedFolders>"
            + m(os.path.join(d, "in"), r"C:\scanhub_in", "true") + m(os.path.join(d, "out"), r"C:\scanhub_out", "false")
            + (m(app, r"C:\scanhub_app", "true") if app else "") + (m(data, r"C:\scanhub_data", "true") if data else "")
            + r"</MappedFolders><LogonCommand><Command>powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\scanhub_in\watch.ps1</Command></LogonCommand></Configuration>")


RUNTIME = re.compile(r"(?i)^(?:msvc[pr]1\d0|vcruntime140|concrt140|vcomp1\d0|mfc1\d0u?|xinput1_[123]|xapofx1_5|x3daudio1_7|xaudio2_7|d3dx(?:9|10|11)_43|d3dcompiler_43|vbscript)"
                     r"(?:_[12]|_threads|_atomic_wait|_codecvt_ids)?\.dll$")


def runtimes(d):
    """Общие библиотеки Microsoft (Visual C++, DirectX) с этого компьютера: в чистой Windows их нет, и многие игры без них только показывают ошибку."""
    import winreg
    root = os.path.expandvars("%SystemRoot%")
    for sub, to in (("System32", "rt64"), ("SysWOW64", "rt32")):
        try:
            os.makedirs(os.path.join(d, to))
            for e in os.scandir(os.path.join(root, sub)):
                if RUNTIME.match(e.name) and e.is_file():
                    shutil.copyfile(e.path, os.path.join(d, to, e.name))
        except OSError:
            pass
    out = {}
    for arch in ("x64", "x86"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes" + "\\" + arch, 0, winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as k:
                out[arch] = {n: winreg.QueryValueEx(k, n)[0] for n in ("Installed", "Major", "Minor", "Bld", "Version")}
        except OSError:
            pass
    return out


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


PLAYERS = ("windowssandboxremotesession.exe", "windowssandboxclient.exe")          # окна Песочницы: они же играют её звук


def _hide(stop):
    """Держит окно Песочницы за краем экрана и сразу возвращает человеку его окно. Пока Песочница впереди, программа внутри может дёргать
    настоящую мышь. Окно ещё и прозрачное: иначе, пока его уводим, на экране мигает чёрный квадрат. Свёрнутым не держим: оно перестаёт рисовать экран."""
    import ctypes
    from ctypes import wintypes as w
    u, k = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
    u.GetWindowThreadProcessId.argtypes, u.IsWindow.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)], [w.HWND]
    u.SetWindowPos.argtypes = [w.HWND, w.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.UINT]
    u.GetWindowRect.argtypes, u.ShowWindow.argtypes = [w.HWND, ctypes.POINTER(w.RECT)], [w.HWND, ctypes.c_int]
    u.GetForegroundWindow.restype = w.HWND
    k.OpenProcess.restype, k.OpenProcess.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.DWORD]
    k.QueryFullProcessImageNameW.argtypes, k.CloseHandle.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)], [w.HANDLE]
    kind = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    u.EnumWindows.argtypes = [kind, w.LPARAM]
    u.GetWindowLongPtrW.restype, u.GetWindowLongPtrW.argtypes = ctypes.c_ssize_t, [w.HWND, ctypes.c_int]
    u.SetWindowLongPtrW.argtypes = [w.HWND, ctypes.c_int, ctypes.c_ssize_t]
    u.SetLayeredWindowAttributes.argtypes = [w.HWND, w.DWORD, ctypes.c_ubyte, w.DWORD]
    ours, known, r = set(), {}, w.RECT()

    def mine(pid):
        name, size = ctypes.create_unicode_buffer(600), w.DWORD(600)
        p = k.OpenProcess(0x1000, False, pid)
        if not p:
            return False
        try:
            return bool(k.QueryFullProcessImageNameW(p, 0, name, ctypes.byref(size))) and os.path.basename(name.value).lower() in PLAYERS
        finally:
            k.CloseHandle(p)

    @kind
    def each(h, _):
        pid = w.DWORD()
        u.GetWindowThreadProcessId(h, ctypes.byref(pid))
        if pid.value not in known:
            known[pid.value] = mine(pid.value)
        if known[pid.value] and h not in ours:
            ours.add(h)
            u.SetWindowLongPtrW(h, -20, u.GetWindowLongPtrW(h, -20) | 0x80000)       # прозрачное: не мелькнёт, пока Windows ставит его посреди экрана
            u.SetLayeredWindowAttributes(h, 0, 0, 2)
        return True

    t0, tried = time.time(), 0
    while not stop.wait(.02 if time.time() - t0 < 40 else .2):
        u.EnumWindows(each, 0)
        far = u.GetSystemMetrics(76) + u.GetSystemMetrics(78) + 200        # правее самого правого монитора
        for h in list(ours):
            if not u.IsWindow(h):
                ours.discard(h)
            elif u.GetWindowRect(h, ctypes.byref(r)) and r.left < far and r.right - r.left > 200:
                u.SetWindowPos(h, 1, far, 100, 0, 0, 0x4011)               # размер прежний, вперёд не выводить, ответа не ждать
        front = u.GetForegroundWindow()
        if front in ours and time.time() - tried > .4:
            tried = time.time()                                            # свернуть невидимое окно: Windows сама вернёт вперёд прежнее; и развернуть, не выводя вперёд
            u.ShowWindow(front, 6)
            u.ShowWindow(front, 4)


class Box:
    """Одна Песочница: открыть и закрыть. Чужую, открытую человеком, не трогаем."""

    def __init__(self, xml, d):
        self.id = self.proc = None
        if _exe("wsb.exe"):
            code, r = _wsb("start", "-c", xml, timeout=180)
            self.id = r.get("Id") or r.get("id")
            if code or not self.id:
                raise RuntimeError(f"Sandbox не открылся (код {code & 0xFFFFFFFF:#x})")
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


FAILED = re.compile(r"(?i)error|required|missing|not found|not installed|could not|cannot|can't|unable|failed|0xc0|ошибк|не удал|не удаётся|не удается|не найден|не установлен|отсутств|не обнаруж|требу")


def stuck(r):
    """Программа показала только окно с ошибкой и дальше не пошла: его текст. Иначе пусто."""
    said = {_s(a, 120): _s(b, 300) for a, b, *_ in _rows(r, "dialogs", 2)}
    if not said or [x for x in _l(r, "windows") if _s(x, 120) not in said] or _rows(r, "drop", 3):
        return ""
    return next((re.sub(r"\s+", " ", f"{a}: {b}" if b else a) for a, b in said.items() if FAILED.search(f"{a} {b}")), "")


def conclude(case, r, emit, calls=None):
    level, score = case.verdict()
    rows = [{"code": c, "kind": case.info(c)[1], "text": case.info(c)[3], "why": case.acts[c], "attack": case.info(c)[4]}
            for c in sorted(case.acts, key=lambda c: (SHOWN[case.info(c)[1]], -case.info(c)[0]))]
    ran, sec = len(_rows(r, "procs", 2)), _n(r, "sec")
    drop = _rows(r, "drop", 3)
    pressed = list(dict.fromkeys(_s(x.split("\t")[-1], 80).strip() for x in _l(r, "pressed")[:60] if isinstance(x, str)))[:8]
    waiting = _s(r.get("waiting"), 120) if isinstance(r.get("waiting"), str) else ""
    facts = {"pressed": pressed, "waiting": waiting, "processes": ran, "sec": sec, "ended": _s(r.get("ended"), 10), "drop": [[x[0], x[2]] for x in drop[:30]], "windows": [_s(x, 120) for x in _l(r, "windows")[:6]],
             "autorun": [x[0].rsplit("|", 1)[-1] for x in _rows(r, "run", 3)][:10], "service": [x[0] for x in _rows(r, "service", 3) if not NOISE_SVC.match(x[1])][:10],
             "blind": r.get("audit") is False, "stuck": stuck(r), "offline": bool(case.net),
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
    if pressed:
        emit("  Sandbox сам нажал в окнах программы: " + ", ".join(f"«{x}»" for x in pressed))
    if case.net:
        emit("  пытался выйти в интернет: " + ", ".join(case.net[:8]))
    if level == "threat":
        out = 1, ["threat", "Опасно"]
    elif level == "suspicious":
        out = 2, ["suspicious", "Подозрительно"]
    elif r.get("error") or not ran:
        out = 5, ["unknown", "Не удалось запустить"]
        emit("\nФайл в Sandbox не запустился" + (f": {_s(r['error'])}" if r.get("error") else "") + ". О нём ничего не известно.")
    elif facts["stuck"]:
        out = 5, ["unknown", "Не запустился"]
        emit(f"\nФайл показал ошибку и дальше не пошёл: «{facts['stuck']}». Значит, Sandbox его не проверил. Такую ошибку иногда показывают и вирусы, чтобы от них отстали. А играм часто нужна видеокарта, а в Sandbox её нет.")
    elif waiting:
        out = 5, ["unknown", "Остановился на окне согласия"]
        emit(f"\nПрограмма ждёт ответа в окне «{waiting}», а нажать за человека не вышло. До её настоящей работы дело не дошло.")
    elif calls and starts.alone(calls, _rows(r, "procs", 2)):
        out = 5, ["unknown", "Запустился только сам батник"]
        emit(f"\n{starts.NOTE}: {starts.names(calls)}. В Sandbox это не запустилось" + (f": в чистой Windows нет {', '.join(calls['tools'])}" if calls["tools"] else "") + ". О самой программе ничего не известно.")
    else:
        out = 0, ["clean", "Плохого не увидел"]
        if facts["blind"]:
            emit("\nСлежка за паролями-приманками в этот раз не сработала, поэтому про них ничего сказать нельзя.")
        if case.net:
            emit("\nФайлу не хватило интернета: он мог показать не всё, что умеет.")
        emit("\nПлохого не увидел. Это не обещание, что файл безопасен: хитрый вирус узнаёт Sandbox и притворяется обычной программой, а интернета внутри нет.")
    return *out, {"acts": rows, "net": case.net, "facts": facts, "score": score, **({"launch": polygon.brief(calls)} if calls else {})}


def job(target, emit, stopped, details, long=False, volume=None, args=None, data=None):
    """Проверка из окна ScanHub. → (код, вердикт, находки для карантина)"""
    why = why_not()
    if why:
        emit(why)
        return 3, ["error", "Sandbox недоступен"], []
    if not can(target):
        emit("В Sandbox запускаются программы, установщики и скрипты. Архив сначала распакуй, документы проверяют другие сканеры.")
        return 3, ["error", "Такие файлы не запускаются"], []
    if os.path.getsize(target) > MAX_FILE:
        emit("Файл больше 2 ГБ, в Sandbox такие не берём.")
        return 3, ["error", "Файл слишком большой"], []
    if shutil.disk_usage(os.path.expandvars("%SystemDrive%") + "\\").free < 3 << 30:
        emit("На диске с Windows меньше 3 ГБ, Sandbox не хватит места.")
        return 3, ["error", "Мало места на диске"], []
    if not _one.acquire(blocking=False):
        emit("Другой файл уже проверяется в Sandbox. Дождись его.")
        return 3, ["error", "Sandbox занят"], []
    box, away, ear = None, threading.Event(), None
    data = data if data and os.path.isdir(os.path.expandvars(data)) else None      # своя папка программы с базами: внутри она только для чтения
    d = os.path.join(BASE, time.strftime("%Y%m%d-%H%M%S"))
    try:
        if busy():
            emit("Sandbox уже открыт. Windows держит только один: закрой его и запусти проверку ещё раз.")
            return 3, ["error", "Sandbox уже открыт"], []
        shutil.rmtree(BASE, ignore_errors=True)            # прошлая проверка больше не нужна
        os.makedirs(os.path.join(d, "in"))
        os.makedirs(os.path.join(d, "out"))
        name, case = os.path.basename(target), judge.Case()
        live.stage("passport")
        judge.passport(case, target, name, emit)
        lost = needs.missing(target) if name.lower().endswith((".exe", ".scr", ".com")) else []
        if lost:                                           # без библиотеки Windows не начнёт запуск: открывать Sandbox на две минуты незачем
            emit(needs.explain(lost))
            emit("Поэтому Sandbox не открываю. Верни файл, лучше всего переустановкой программы, и проверь ещё раз.")
            details.append({"file": target, "name": name, "level": "unknown", "acts": [], "net": [], "facts": {}, "lost": lost})
            return 5, ["unknown", "Не запустится: нет " + lost[0]], []
        weigh = {}
        alone = bool(UNINSTALL.match(name))
        calls = starts.read(target)
        home = os.path.normcase(os.path.dirname(os.path.abspath(target))) + os.sep
        beside = [f["path"] for f in calls.get("files", []) if not f["by"] and os.path.normcase(f["path"]).startswith(home)]
        if calls:
            emit("Батник запускает: " + starts.names(calls) + ".")
        app = None if alone else app_folder(target, weigh, need=bool(beside))
        most, heavy, links, load = 0, [], [], weigh.get("size", 0)
        big = weigh.get("size", 0) > BIG_APP               # игры на десятки гигабайт: крупные данные внутрь не копируем, а даём читать с диска
        if big:
            most, heavy, links, load = share(weigh["files"])
        if app:
            emit("Папка программы большая: в Sandbox копирую её программы и мелкие файлы, а крупные данные она прочитает с диска. Изменить их она не сможет." if big else
                 "Программе нужны файлы рядом, поэтому в Sandbox копирую всю её папку.")
        else:
            shutil.copyfile(target, os.path.join(d, "in", "sample.bin"))
        if beside and not app:                             # всю папку брать нельзя или незачем: хватит самих файлов
            left = 700 << 20
            for p in beside:
                to = os.path.join(d, "in", "near", os.path.relpath(p, os.path.dirname(os.path.abspath(target))))
                left -= os.path.getsize(p)
                if left > 0:
                    os.makedirs(os.path.dirname(to), exist_ok=True)
                    shutil.copyfile(p, to)
        if alone:
            os.makedirs(os.path.join(d, "in", "near"))
            for x in (".dat", ".msg"):
                p = os.path.splitext(target)[0] + x
                if os.path.isfile(p) and os.path.getsize(p) < 64 << 20:
                    shutil.copyfile(p, os.path.join(d, "in", "near", os.path.basename(p)))
            emit("Это удалятор программы: беру только его файлы, а не всю её папку. Удалять ему внутри нечего.")
        shutil.copyfile(os.path.join(HERE, "sandbox_watch.ps1"), os.path.join(d, "in", "watch.ps1"))
        args = args if args is not None else polygon.silent_args(target) if target.lower().endswith(".exe") else ""
        with open(os.path.join(d, "in", "job.json"), "w", encoding="utf-8") as f:
            json.dump({"name": name, "args": args, "press": PRESS, "data": data or "", "seconds": LONG if long else SECONDS, "link": big, "most": most, "heavy": heavy, "links": links, "stores": list(STORES), "vc": runtimes(os.path.join(d, "in"))}, f, ensure_ascii=False)
        live.stage("open", run=os.path.basename(d))
        emit("Открываю чистую Windows. Её окно остаётся за краем экрана и не мешает, а экран виден здесь, в ScanHub.")
        threading.Thread(target=_hide, args=(away,), daemon=True).start()
        ear = sound.start(PLAYERS, volume, away) if volume else None
        box = Box(config(d, app, os.path.expandvars(data) if data else None), d)
        r = _follow(d, box, emit, stopped, LONG if long else SECONDS, load)
        if isinstance(r, tuple):
            return r
        assess(case, r)
        code, v, info = conclude(case, r, emit, calls)
        shot = _read(d, "screen.jpg", 4 << 20)
        info["shot"] = bool(shot and shot[:3] == b"\xff\xd8\xff")
        details.append({"file": target, "name": name, "level": v[0], **info})
        found = []
        if v[0] == "threat" and "SIG_TRUSTED" not in case.acts:
            found.append({"path": target, "name": info["acts"][0]["text"], "engine": "Sandbox", "real": True, "sev": "threat"})
        return code, v, found
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        emit(f"[ScanHub] ошибка: {e}")
        return 3, ["error", "Sandbox не открылся"], []
    finally:
        if box:
            live.stage("close")
            box.close()
        away.set()
        if ear:
            ear.join(3)                                    # вернуть прежнюю громкость раньше, чем откроется следующая
        shutil.rmtree(os.path.join(d, "in"), ignore_errors=True)
        _one.release()


def _follow(d, box, emit, stopped, limit, load=0):
    t0, last, seen, told = time.time(), "", 0, False
    while True:
        if stopped():
            return 4, ["unknown", "Остановлено"], []
        st = _json(d, "state.json", 1 << 20) or {}
        stage = st.get("stage") if isinstance(st.get("stage"), str) else None
        if stage != last and stage in ("prepare", "copy", "run", "judge", "done"):
            last, seen = stage, time.time()
            live.stage({"prepare": "prepare", "copy": "prepare", "done": "judge"}.get(stage, stage))
            emit({"prepare": "Windows открылась. Раскладываю приманки: ненастоящие документы, пароли и кошельки.", "copy": "Копирую программу.",
                  "run": "Файл запущен, слежу.", "judge": "Сравниваю Windows до и после.", "done": "Отчёт готов."}[stage])
        if stage == "copy" and st.get("at") != told:       # копирование живо: ждём, сколько нужно, но не вечно
            told, seen = st.get("at"), time.time()
            live.tell(copy=min(.99, _n(st, "done") / max(1, load >> 20)) if load else None)
        if stage == "run":
            seen = time.time() if st.get("at") != told else seen
            told = st.get("at")
            limit = max(limit, min(limit + 60, _n(st, "limit")))
            live.tell(until=time.time() + max(0, limit - _n(st, "sec")), after=15, sec=_n(st, "sec"), limit=limit, alive=_n(st, "alive"), names=[_s(x, 60) for x in _l(st, "names")[:8]],
                      windows=[_s(x, 80) for x in _l(st, "windows")[:4]], shot=os.path.isfile(os.path.join(d, "out", "screen.jpg")),
                      pressed=[_s(x.split("\t")[-1], 80).strip() for x in _l(st, "pressed")[:3] if isinstance(x, str)])
        if stage == "done":
            r = _json(d, "result.json")
            if r:
                return r
        wait = 180 if not last else 90 if last == "run" else 240
        if time.time() - (seen or t0) > wait or time.time() - t0 > limit + 700:
            if last in ("run", "judge"):
                emit("Наблюдатель внутри замолчал: файл мог его закрыть или сломать саму Windows. Обычные программы так не делают.")
                return 2, ["suspicious", "Сломал наблюдение"], []
            if last == "copy" and box.alive():
                emit("Программа слишком долго копировалась внутрь. Диск занят или медленный: попробуй ещё раз, когда он освободится.")
                return 3, ["error", "Не успел скопировать программу"], []
            emit("Sandbox открылся, но проверка внутри не началась." if box.alive() else "Окно Sandbox закрыто до конца проверки.")
            return 3, ["error", "Проверка не началась"], []
        if time.time() - t0 > 20 and int(time.time()) % 5 == 0 and not box.alive():
            emit("Окно Sandbox закрыто до конца проверки.")
            return 4, ["unknown", "Окно закрыто"], []
        if _swollen(d):
            emit("Файл начал забивать общую папку, поэтому Sandbox закрываю.")
            return 2, ["suspicious", "Забивал диск"], []
        time.sleep(1)


def shot(run):
    """Последний снимок экрана Песочницы, для окна ScanHub. Хранится до следующего запуска."""
    if not re.fullmatch(r"\d{8}-\d{6}", str(run)):
        return None
    b = _read(os.path.join(BASE, run), "screen.jpg", 4 << 20)
    return b if b and b[:3] == b"\xff\xd8\xff" else None
