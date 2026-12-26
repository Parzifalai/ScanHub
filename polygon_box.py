"""Клетка для наблюдателя «Полигона»: отдельный процесс с низким уровнем доверия и жёсткими пределами.

Файл и так живёт только внутри эмулятора. Клетка нужна на случай ошибки в самом эмуляторе: процесс не может писать никуда,
кроме своей временной папки, запускать другие программы, занять всю память или пережить ScanHub. На Windows 8 и новее это ещё и
AppContainer: документы и пароли хозяина ПК ему не прочитать, в интернет не выйти.
Прав администратора не требует.
"""
import contextlib
import ctypes
import hashlib
import os
import subprocess
import time
from ctypes import wintypes as w

MEM_LIMIT = 3 << 30
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)


class SI(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("r", w.LPWSTR), ("desk", w.LPWSTR), ("title", w.LPWSTR), ("x", w.DWORD), ("y", w.DWORD), ("xs", w.DWORD),
                ("ys", w.DWORD), ("xc", w.DWORD), ("yc", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD), ("show", w.WORD), ("cb2", w.WORD),
                ("r2", ctypes.c_void_p), ("i", w.HANDLE), ("o", w.HANDLE), ("e", w.HANDLE)]


class PI(ctypes.Structure):
    _fields_ = [("p", w.HANDLE), ("t", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


class BASIC(ctypes.Structure):
    _fields_ = [("pt", ctypes.c_int64), ("jt", ctypes.c_int64), ("flags", w.DWORD), ("mn", ctypes.c_size_t), ("mx", ctypes.c_size_t),
                ("active", w.DWORD), ("aff", ctypes.c_size_t), ("prio", w.DWORD), ("sched", w.DWORD)]


class EXT(ctypes.Structure):
    _fields_ = [("b", BASIC), ("io", ctypes.c_uint64 * 6), ("pmem", ctypes.c_size_t), ("jmem", ctypes.c_size_t), ("pp", ctypes.c_size_t),
                ("pj", ctypes.c_size_t)]


class SIEX(ctypes.Structure):
    _fields_ = [("si", SI), ("attrs", ctypes.c_void_p)]


class CAPS(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("caps", ctypes.c_void_p), ("n", w.DWORD), ("r", w.DWORD)]


class SIDATTR(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attr", w.DWORD)]


for f, res, args in ((k32.CreateJobObjectW, w.HANDLE, [ctypes.c_void_p, w.LPCWSTR]), (k32.GetCurrentProcess, w.HANDLE, []),
                     (k32.SetInformationJobObject, w.BOOL, [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]),
                     (k32.AssignProcessToJobObject, w.BOOL, [w.HANDLE, w.HANDLE]), (k32.ResumeThread, w.DWORD, [w.HANDLE]),
                     (k32.WaitForSingleObject, w.DWORD, [w.HANDLE, w.DWORD]), (k32.TerminateJobObject, w.BOOL, [w.HANDLE, w.UINT]),
                     (k32.GetExitCodeProcess, w.BOOL, [w.HANDLE, ctypes.POINTER(w.DWORD)]), (k32.CloseHandle, w.BOOL, [w.HANDLE]),
                     (k32.LocalFree, ctypes.c_void_p, [ctypes.c_void_p]), (k32.TerminateProcess, w.BOOL, [w.HANDLE, w.UINT]),
                     (adv.OpenProcessToken, w.BOOL, [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]),
                     (adv.CreateRestrictedToken, w.BOOL, [w.HANDLE, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD,
                                                          ctypes.c_void_p, ctypes.POINTER(w.HANDLE)]),
                     (adv.ConvertStringSidToSidW, w.BOOL, [w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]), (adv.GetLengthSid, w.DWORD, [ctypes.c_void_p]),
                     (adv.SetTokenInformation, w.BOOL, [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]),
                     (adv.CreateProcessAsUserW, w.BOOL, [w.HANDLE, w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD,
                                                         ctypes.c_void_p, w.LPCWSTR, ctypes.POINTER(SI), ctypes.POINTER(PI)])):
    f.restype, f.argtypes = res, args


def _need(ok, what):
    if not ok:
        raise OSError(f"{what}: {ctypes.WinError(ctypes.get_last_error())}")


CAGE = "ScanHub.Polygon"
ICACLS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")      # полный путь: рядом с проверяемым файлом может лежать чужой icacls
HOME = os.path.dirname(os.path.abspath(__file__))


def _sid():
    """Номер клетки: выводится из её имени."""
    p = ctypes.c_void_p()
    f = ctypes.WinDLL("userenv").DeriveAppContainerSidFromAppContainerName
    f.argtypes, f.restype = [w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_long
    if f(CAGE, ctypes.byref(p)):
        raise OSError("клетка недоступна")
    return p


def sid_text():
    p, s = _sid(), w.LPWSTR()
    f = adv.ConvertSidToStringSidW
    f.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)]
    _need(f(p, ctypes.byref(s)), "номер клетки")
    out = s.value
    k32.LocalFree(ctypes.cast(s, ctypes.c_void_p))
    adv.FreeSid.argtypes = [ctypes.c_void_p]
    adv.FreeSid(p)
    return out


def known():
    """Есть ли в Windows запись о клетке."""
    return os.path.isdir(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Packages", CAGE))


def forget():
    """Убрать запись о клетке из Windows: при удалении ScanHub."""
    try:
        ctypes.WinDLL("userenv").DeleteAppContainerProfile(ctypes.c_wchar_p(CAGE))
    except (OSError, AttributeError):
        pass


_open, _shut = set(), set()


def again():
    """Забыть, что уже открыто: следующая попытка выдаст права заново."""
    _open.clear()
    _shut.clear()


def let(path, write=False):
    """Пустить клетку в папку или файл: иначе она не видит вообще ничего, кроме системных библиотек."""
    if path in _open:
        return
    real = os.path.normcase(os.path.realpath(path))
    if not write and not real.startswith(os.path.normcase(os.path.realpath(HOME)) + os.sep):
        if "POLYGON_LET" in os.environ:                    # облачная проверка: там Python стоит отдельно
            pass
        else:
            raise OSError("права меняем только внутри папки ScanHub")
    mark = ("(OI)(CI)" if os.path.isdir(path) else "") + ("(M)" if write else "(RX)")
    r = subprocess.run([ICACLS, path, "/grant", f"*{sid_text()}:{mark}", "/q"], capture_output=True, creationflags=0x08000000)
    if r.returncode:
        raise OSError("не удалось открыть папку для клетки")
    _shut.discard(path)
    if not write:
        _open.add(path)


def low_dir(path, full=True):
    """Разрешить процессу с низким уровнем доверия писать в эту папку."""
    try:
        if full:
            let(path, True)
    except (OSError, AttributeError):
        pass                                               # Windows без AppContainer: останется клетка попроще
    r = subprocess.run([ICACLS, path, "/setintegritylevel", "(OI)(CI)L"], capture_output=True, creationflags=0x08000000)
    if r.returncode:
        raise OSError("не удалось подготовить временную папку")


def _token():
    cur, new, sid = w.HANDLE(), w.HANDLE(), ctypes.c_void_p()
    _need(adv.OpenProcessToken(k32.GetCurrentProcess(), 0x8B, ctypes.byref(cur)), "права процесса")
    try:
        _need(adv.CreateRestrictedToken(cur, 0x1, 0, None, 0, None, 0, None, ctypes.byref(new)), "урезание прав")      # убрать все привилегии
        _need(adv.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)), "уровень доверия")
        lab = SIDATTR(sid, 0x20)
        _need(adv.SetTokenInformation(new, 25, ctypes.byref(lab), ctypes.sizeof(lab) + adv.GetLengthSid(sid)), "уровень доверия")
    finally:
        k32.CloseHandle(cur)
        if sid:
            k32.LocalFree(sid)
    return new


def _spawn(tok, args, cmd, block, cwd, pi, reads):
    """Запуск в AppContainer. False — здесь так нельзя, и нужен старый способ."""
    sid = attrs = None
    try:
        for p in reads:
            let(p)
        sid, old = _sid(), ctypes.c_void_p()
        make = ctypes.WinDLL("userenv").CreateAppContainerProfile
        make.argtypes, make.restype = [w.LPCWSTR] * 3 + [ctypes.c_void_p, w.DWORD, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_uint32
        for i in range(5):                                 # два первых запуска сразу мешают друг другу
            if make(CAGE, CAGE, "ScanHub", None, 0, ctypes.byref(old)) in (0, 0x800700B7):      # второе — «уже есть»
                break
            time.sleep(0.2)
        else:
            return False
        size = ctypes.c_size_t()
        k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attrs = ctypes.create_string_buffer(size.value)
        if not k32.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size)):
            return False
        caps = CAPS(sid, None, 0, 0)                       # ни одного разрешения: ни сети, ни документов, ни устройств
        k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        if not k32.UpdateProcThreadAttribute(attrs, 0, 0x20009, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
            return False
        x = SIEX()
        x.si.cb, x.attrs = ctypes.sizeof(x), ctypes.addressof(attrs)
        return bool(adv.CreateProcessAsUserW(tok, args[0], cmd, None, None, False, 0x4 | 0x400 | 0x08000000 | 0x4000 | 0x80000, block, cwd,
                                             ctypes.cast(ctypes.byref(x), ctypes.POINTER(SI)), ctypes.byref(pi)))
    except (OSError, AttributeError):
        return False
    finally:
        if attrs is not None:
            k32.DeleteProcThreadAttributeList(attrs)
        if sid:
            adv.FreeSid.argtypes = [ctypes.c_void_p]
            adv.FreeSid(sid)


@contextlib.contextmanager
def alone(stopped=lambda: False, wait=3600):
    """Один процесс из этой папки ScanHub за раз: у всех прогонов одна клетка, и чужой прогон она бы видела. → пустили ли"""
    k32.CreateMutexW.restype, k32.CreateMutexW.argtypes = w.HANDLE, [ctypes.c_void_p, w.BOOL, w.LPCWSTR]
    k32.ReleaseMutex.argtypes = [w.HANDLE]
    h = k32.CreateMutexW(None, False, "Local\\ScanHub.Polygon." + hashlib.sha256(os.path.normcase(os.path.realpath(HOME)).encode()).hexdigest()[:16])
    got, end = False, time.time() + wait
    while h and not got and not stopped() and time.time() < end:
        got = k32.WaitForSingleObject(h, 500) in (0, 0x80)      # 0x80 — прежний хозяин закрылся
    try:
        yield got
    finally:
        if got:
            k32.ReleaseMutex(h)
        if h:
            k32.CloseHandle(h)


last = {"container": False}                                # каким способом запустили в последний раз: для проверки


def drives(*paths):
    """Номера томов: по ним клетка узнаёт букву диска, спросить её у Windows ей не дают."""
    out = {}
    for p in paths:
        d, n = os.path.splitdrive(os.path.realpath(p))[0], w.DWORD()
        if d and k32.GetVolumeInformationW(d + "\\", None, 0, ctypes.byref(n), None, None, None, 0):
            out[n.value] = d
    return [[k, v] for k, v in out.items()]


def run(args, cwd, env, limit, stopped=lambda: False, reads=(), full=True):
    """Запустить и дождаться. → (код или None, если остановили снаружи). Если клетку собрать нельзя — исключение, без неё не запускаем.

    full=False — сразу старый способ: им проверяем ещё раз, если в полной клетке эмулятор не завёлся.
    reads — что клетке можно читать, кроме рабочей папки: Python, эмулятор, сам наблюдатель."""
    tok, job, pi = _token(), None, PI()
    try:
        job = k32.CreateJobObjectW(None, None)
        _need(job, "пределы процесса")
        x = EXT()
        # один процесс, предел памяти, убить вместе со ScanHub, без окон ошибок
        x.b.flags, x.b.active, x.pmem = 0x8 | 0x100 | 0x2000 | 0x400, 1, MEM_LIMIT
        _need(k32.SetInformationJobObject(job, 9, ctypes.byref(x), ctypes.sizeof(x)), "пределы процесса")
        ui = w.DWORD(0xFF)                                 # ни буфера обмена, ни чужих окон, ни выключения ПК
        _need(k32.SetInformationJobObject(job, 4, ctypes.byref(ui), 4), "пределы процесса")
        si = SI()
        si.cb = ctypes.sizeof(si)
        block = ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda t: t[0].upper())) + "\0")
        cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        for i in range(2 if full else 0):
            last["container"] = _spawn(tok, args, cmd, block, cwd, pi, [os.path.dirname(os.path.abspath(args[0])), *reads])
            if last["container"]:
                break
            again()                                        # права могли пропасть: выдаём заново и пробуем ещё раз
        if full and not last["container"]:
            raise OSError("клетка не запустилась")         # сами на клетку попроще не переходим: это решают заранее и не по проверяемому файлу
        if not full:
            last["container"] = False
            home = os.path.normcase(os.path.realpath(HOME)) + os.sep
            for p in (os.path.dirname(os.path.abspath(args[0])), *reads):      # с правом для полной клетки старый способ эти папки не видит
                if p in _shut or p != cwd and p not in _open and not os.path.normcase(os.path.realpath(p)).startswith(home):
                    continue                               # чужие папки не трогаем
                try:
                    subprocess.run([ICACLS, p, "/remove", "*" + sid_text(), "/t", "/q"], capture_output=True, creationflags=0x08000000)
                except (OSError, AttributeError):
                    break                                  # в этой Windows полной клетки нет, и прав для неё тоже
                _open.discard(p)
                if p != cwd:
                    _shut.add(p)
            _need(adv.CreateProcessAsUserW(tok, args[0], cmd, None, None, False, 0x4 | 0x400 | 0x08000000 | 0x4000, block, cwd,
                                           ctypes.byref(si), ctypes.byref(pi)), "запуск наблюдателя")
        if not k32.AssignProcessToJobObject(job, pi.p):
            k32.TerminateProcess(pi.p, 1)
            _need(False, "пределы процесса")
        k32.ResumeThread(pi.t)
        end = time.time() + limit
        while k32.WaitForSingleObject(pi.p, 200) == 0x102:
            if time.time() > end or stopped():
                k32.TerminateJobObject(job, 1)
                k32.WaitForSingleObject(pi.p, 5000)
                return None
        code = w.DWORD()
        k32.GetExitCodeProcess(pi.p, ctypes.byref(code))
        return code.value
    finally:
        for h in (pi.t, pi.p, job, tok):
            if h:
                k32.CloseHandle(h)


def clean_env(tmp):
    """Окружение наблюдателя: ничего личного, ключей ScanHub в нём нет."""
    keep = {k: os.environ[k] for k in ("SystemRoot", "windir", "SystemDrive", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE") if k in os.environ}
    return {**keep, "LOCALAPPDATA": tmp, "TEMP": tmp, "TMP": tmp, "PATH": os.path.join(keep.get("SystemRoot", r"C:\Windows"), "System32"), "PYTHONUTF8": "1"}
