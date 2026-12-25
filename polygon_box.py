"""Клетка для наблюдателя «Полигона»: отдельный процесс с низким уровнем доверия и жёсткими пределами.

Файл и так живёт только внутри эмулятора. Клетка нужна на случай ошибки в самом эмуляторе: процесс не может писать никуда,
кроме своей временной папки, запускать другие программы, занять всю память или пережить ScanHub.
Прав администратора не требует.
"""
import ctypes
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


def low_dir(path):
    """Разрешить процессу с низким уровнем доверия писать в эту папку."""
    r = subprocess.run(["icacls", path, "/setintegritylevel", "(OI)(CI)L"], capture_output=True, creationflags=0x08000000)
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


def run(args, cwd, env, limit, stopped=lambda: False):
    """Запустить и дождаться. → (код или None, если остановили снаружи). Если клетку собрать нельзя — исключение, без неё не запускаем."""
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
    return {**keep, "TEMP": tmp, "TMP": tmp, "PATH": os.path.join(keep.get("SystemRoot", r"C:\Windows"), "System32"), "PYTHONUTF8": "1"}
