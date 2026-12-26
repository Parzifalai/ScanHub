"""Запуск служебных команд Windows без сюрпризов: с пределом времени и без чужих модулей PowerShell.

Подключается раньше всех: убирает из окружения PSModulePath. Если ScanHub запущен из PowerShell 7, эта переменная ведёт
в папки PowerShell 7, и Windows PowerShell 5.1 не может загрузить свои же модули — например, проверку цифровых подписей.
Без переменной Windows PowerShell берёт правильные пути сам."""
import ctypes
import filecmp
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import time

NO_WINDOW = 0x08000000
os.environ.pop("PSModulePath", None)
UTF8 = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "


def run(cmd, timeout=60, **kw):
    """Как subprocess.run с захватом вывода, но зависшая или отсутствующая команда даёт код -1, а не вечное ожидание."""
    text = any(kw.get(k) for k in ("text", "encoding", "errors", "universal_newlines"))
    if text:
        kw.setdefault("errors", "replace")             # буква, которой нет в кодировке, — не повод падать
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW, **kw)
    except (OSError, subprocess.TimeoutExpired):
        empty = "" if text else b""
        return subprocess.CompletedProcess(cmd, -1, empty, empty)


# ---------------------------------------------------------------- сертификаты сайтов на новой Windows

_asked = {}


def ask_windows(host, port=443):
    """Попросить саму Windows открыть сайт: она проверит сертификат и, если корень есть в списке Microsoft, добавит его к себе."""
    at, ok = _asked.get((host, port), (-1e9, False))
    if time.monotonic() - at < (600 if ok else 60):
        return ok                                          # сертификат уже подгружен (или только что не вышло)
    P, U = ctypes.c_void_p, ctypes.c_uint32
    try:
        w = ctypes.WinDLL("winhttp")
        for f, a in ((w.WinHttpOpen, [ctypes.c_wchar_p, U, P, P, U]), (w.WinHttpConnect, [P, ctypes.c_wchar_p, ctypes.c_ushort, U]),
                     (w.WinHttpOpenRequest, [P, ctypes.c_wchar_p, ctypes.c_wchar_p, P, P, P, U])):
            f.restype, f.argtypes = P, a
        w.WinHttpSetTimeouts.argtypes = [P] + [ctypes.c_int] * 4
        w.WinHttpSendRequest.argtypes = [P, P, U, P, U, U, P]
        w.WinHttpCloseHandle.argtypes = [P]
    except (OSError, AttributeError):
        return False
    s = c = r = None
    try:
        s = w.WinHttpOpen("ScanHub", 4, None, None, 0) or w.WinHttpOpen("ScanHub", 0, None, None, 0)
        w.WinHttpSetTimeouts(s, 10000, 10000, 15000, 15000)
        c = w.WinHttpConnect(s, host, port, 0)
        r = w.WinHttpOpenRequest(c, "HEAD", "/", None, None, None, 0x800000)      # 0x800000 — только https
        ok = bool(r and w.WinHttpSendRequest(r, None, 0, None, 0, 0, None))
        _asked[(host, port)] = time.monotonic(), ok
        return ok
    finally:
        for h in (r, c, s):
            if h:
                w.WinHttpCloseHandle(h)


_connect = http.client.HTTPSConnection.connect


def _https(self):
    """Новая Windows знает не все корневые сертификаты: остальные она подгружает, когда встретит. Python этого не умеет,
    и на новом ПК не скачивалось ничего. Проверка остаётся прежней: незнакомый Windows сертификат по-прежнему отказ."""
    try:
        return _connect(self)
    except ssl.SSLCertVerificationError as e:
        if self.sock:                                      # не self.close(): он забыл бы, что запрос уже начат
            self.sock.close()
            self.sock = None
        if e.verify_code not in (2, 19, 20, 21) or not ask_windows(self._tunnel_host or self.host, self._tunnel_port or self.port or 443):
            raise
    self._context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return _connect(self)


http.client.HTTPSConnection.connect = _https


def save_json(path, value, indent=None):
    """Запись через временный файл: если ScanHub закроют или выключится ПК посреди записи, старый файл останется целым."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{os.urandom(3).hex()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, indent=indent)
            f.flush()
            os.fsync(f.fileno())                       # иначе после пропажи питания файл может оказаться пустым
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# ---------------------------------------------------------------- обновление ScanHub: замена файлов с возвратом назад

def _put(src, dst):
    """Поставить файл на место dst целиком (без момента, когда dst наполовину записан). Занятый ScanHub.exe отодвигается в .old."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        os.replace(src, dst)
    except PermissionError:
        old = f"{dst}.{os.urandom(3).hex()}.old"
        os.replace(dst, old)
        try:
            os.replace(src, dst)
        except OSError:
            os.replace(old, dst)
            raise


def _inside(rel):
    """Путь остаётся внутри папки ScanHub."""
    return bool(rel) and not os.path.isabs(rel) and rel[0] not in "\\/" and ":" not in rel and ".." not in re.split(r"[\\/]", rel)


def _drop(path):
    """Удалить пометку, даже если её на секунду занял антивирус: оставшись, она вернула бы прежнюю версию."""
    for i in range(20):
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if i == 19:
                raise
            time.sleep(0.25)


def _undo(root, work, files):
    left = []
    for rel in reversed(files):
        dst, bak = os.path.join(root, rel), os.path.join(work, "old", rel)
        try:
            if os.path.exists(bak):
                if os.path.exists(dst) and filecmp.cmp(bak, dst, shallow=False):
                    continue                           # этот файл не менялся
                shutil.copy2(bak, bak + ".back")
                _put(bak + ".back", dst)
            elif os.path.exists(dst):              # файла раньше не было
                os.remove(dst)
        except OSError:
            left.append(rel)
    return left


def _born(pid):
    """Когда запущен процесс: номер после перезагрузки может достаться другой программе, а пара «номер и время» — нет."""
    try:
        import psutil
        return psutil.Process(pid).create_time()
    except Exception:
        return None


def swap_files(root, work, files, tell=lambda n: None):
    """Новые файлы лежат в work\\new. Сначала копируем в work\\old всё, что заменим, и только потом меняем файлы по одному;
    если хоть один не встал — возвращаем прежние. Список лежит в work\\swap.json: если питание пропало посреди замены,
    следующий запуск ScanHub сам вернёт прежнюю версию (recover_update)."""
    # последними — quiet.py и scanhub.py: они возвращают прежнюю версию после обрыва и должны загружаться в любой момент замены
    files = sorted(files, key=lambda r: {"quiet.py": 1, "scanhub.py": 2}.get(r.lower(), 0))
    if not all(map(_inside, files)):
        raise RuntimeError("в обновлении неверный путь к файлу")
    note = os.path.join(work, "swap.json")
    if os.path.exists(note):
        raise RuntimeError("прошлое обновление не закончилось. Перезапусти ScanHub и попробуй ещё раз")
    shutil.rmtree(os.path.join(work, "old"), ignore_errors=True)      # копии прошлого обновления вернули бы не ту версию
    for rel in files:
        dst = os.path.join(root, rel)
        if os.path.exists(dst):
            bak = os.path.join(work, "old", rel)
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            shutil.copy2(dst, bak)
    save_json(note, {"pid": os.getpid(), "born": _born(os.getpid()), "files": files})
    try:
        for i, rel in enumerate(files, 1):
            _put(os.path.join(work, "new", rel), os.path.join(root, rel))
            tell(i)
    except OSError as e:
        left = _undo(root, work, files[:i])
        if not left:
            _drop(note)
        raise RuntimeError(f"не удалось заменить файл {rel}: {e.strerror or e}. " +
                           ("Вернул прежнюю версию — ScanHub работает как раньше." if not left else
                            "Часть прежних файлов вернуть не вышло — перезапусти ScanHub, он попробует ещё раз.")) from None
    _drop(note)


def recover_update(root):
    """Обновление оборвалось посреди замены файлов — вернуть прежние. Возвращает True, если прежняя версия вернулась целиком."""
    work = os.path.join(root, "data", "update")
    note = os.path.join(work, "swap.json")
    try:
        with open(note, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return False
    try:
        if d["pid"] != os.getpid() and d.get("born") and _born(d["pid"]) == d["born"]:
            return False                               # замена идёт прямо сейчас
        files = [f for f in d["files"] if _inside(f)]
    except (KeyError, TypeError):
        return False
    for n in range(4):                                 # файл бывает занят секунду-другую (антивирус, прежнее окно)
        left = _undo(root, work, files)
        if not left:
            break
        time.sleep(1)
    if left:
        return False                                   # вернулось не всё: копия цела, повторим при следующем запуске
    _drop(note)
    return True
