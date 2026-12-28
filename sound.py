"""Громкость одной программы в Windows — то же, что её ползунок в «Микшере громкости». Общую громкость и другие программы не трогаем."""
import ctypes
import os
import threading
from ctypes import wintypes as w

HR, P = ctypes.HRESULT, ctypes.c_void_p


class GUID(ctypes.Structure):
    _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", ctypes.c_ubyte * 8)]

    def __init__(self, s):
        super().__init__()
        ctypes.oledll.ole32.CLSIDFromString("{" + s + "}", ctypes.byref(self))


def _call(obj, n, types, *args):
    """Метод №n COM-объекта; при ошибке бросает OSError."""
    table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(P))).contents
    return ctypes.WINFUNCTYPE(HR, P, *types)(table[n])(obj, *args)


def _free(obj):
    if obj:
        table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(P))).contents
        ctypes.WINFUNCTYPE(w.ULONG, P)(table[2])(obj)


def _ask(obj, iid):
    out = P()
    _call(obj, 0, [P, P], ctypes.byref(GUID(iid)), ctypes.byref(out))
    return out


def _name(pid):
    k = ctypes.WinDLL("kernel32")
    k.OpenProcess.restype, k.OpenProcess.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.DWORD]
    k.QueryFullProcessImageNameW.argtypes, k.CloseHandle.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)], [w.HANDLE]
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return ""
    try:
        buf, n = ctypes.create_unicode_buffer(600), w.DWORD(600)
        return os.path.basename(buf.value).lower() if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
    finally:
        k.CloseHandle(h)


def each(names, act):
    """act(громкость: COM-объект, ключ) для звука программ из names на всех включённых колонках и наушниках. → сколько нашли"""
    n, got = 0, []
    keep = lambda o: (got.append(o), o)[1]
    try:
        root = P()
        ctypes.oledll.ole32.CoCreateInstance(ctypes.byref(GUID("BCDE0395-E52F-467C-8E3D-C4579291692E")), None, 23,
                                             ctypes.byref(GUID("A95664D2-9614-4F35-A746-DE8DB63617E6")), ctypes.byref(root))
        keep(root)
        devs, count = P(), w.UINT()
        _call(root, 3, [ctypes.c_int, w.DWORD, P], 0, 1, ctypes.byref(devs))          # только воспроизведение, только включённые
        _call(keep(devs), 3, [P], ctypes.byref(count))
        for i in range(count.value):
            try:
                dev, man, lst, total = P(), P(), P(), ctypes.c_int()
                _call(devs, 4, [w.UINT, P], i, ctypes.byref(dev))
                _call(keep(dev), 3, [P, w.DWORD, P, P], ctypes.byref(GUID("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F")), 23, None, ctypes.byref(man))
                _call(keep(man), 5, [P], ctypes.byref(lst))
                _call(keep(lst), 3, [P], ctypes.byref(total))
                for j in range(total.value):
                    one, pid = P(), w.DWORD()
                    _call(lst, 4, [ctypes.c_int, P], j, ctypes.byref(one))
                    two = keep(_ask(keep(one), "BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D"))
                    try:
                        _call(two, 14, [P], ctypes.byref(pid))
                    except OSError:
                        continue
                    if pid.value and _name(pid.value) in names:
                        act(keep(_ask(one, "87CE5498-68D6-44E5-9215-6DA47EF883D8")), (i, pid.value))
                        n += 1
            except OSError:
                continue                                   # колонки отключили на ходу: остальные всё равно пройдём
    finally:
        for o in reversed(got):
            _free(o)
    return n


def get(vol):
    v = ctypes.c_float()
    _call(vol, 4, [P], ctypes.byref(v))
    return v.value


def put(vol, x):
    _call(vol, 3, [ctypes.c_float, P], max(0.0, min(1.0, x)), None)


def hold(names, level, stop):
    """Держит громкость программ names на level() (0–100), пока не попросят остановиться, потом возвращает прежнюю:
    Windows запоминает её для программы навсегда."""
    was = {}

    def act(vol, key):
        now = get(vol)
        was.setdefault(key, now)
        want = level() / 100
        if abs(now - want) > .004:
            put(vol, want)

    def back(vol, key):
        if key in was:
            put(vol, was[key])

    ole = ctypes.WinDLL("ole32")
    ole.CoInitializeEx(None, 0)
    try:
        while not stop.wait(.15):
            try:
                each(names, act)
            except OSError:
                stop.wait(2)                               # звуковой службы нет: не долбим её
        try:
            each(names, back)
        except OSError:
            pass
    finally:
        ole.CoUninitialize()


def start(names, level, stop):
    t = threading.Thread(target=hold, args=(names, level, stop), daemon=True)
    t.start()
    return t
