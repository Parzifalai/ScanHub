"""Запуск служебных команд Windows без сюрпризов: с пределом времени и без чужих модулей PowerShell.

Подключается раньше всех: убирает из окружения PSModulePath. Если ScanHub запущен из PowerShell 7, эта переменная ведёт
в папки PowerShell 7, и Windows PowerShell 5.1 не может загрузить свои же модули — например, проверку цифровых подписей.
Без переменной Windows PowerShell берёт правильные пути сам."""
import filecmp
import json
import os
import re
import shutil
import subprocess
import time

NO_WINDOW = 0x08000000
os.environ.pop("PSModulePath", None)
UTF8 = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "


def run(cmd, timeout=60, **kw):
    """Как subprocess.run с захватом вывода, но зависшая или отсутствующая команда даёт код -1, а не вечное ожидание."""
    if kw.get("text"):
        kw.setdefault("errors", "replace")             # буква, которой нет в кодировке, — не повод падать
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW, **kw)
    except (OSError, subprocess.TimeoutExpired):
        empty = "" if kw.get("text") else b""
        return subprocess.CompletedProcess(cmd, -1, empty, empty)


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
    for rel in files:
        dst = os.path.join(root, rel)
        if os.path.exists(dst):
            bak = os.path.join(work, "old", rel)
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            shutil.copy2(dst, bak)
    note = os.path.join(work, "swap.json")
    save_json(note, {"pid": os.getpid(), "born": _born(os.getpid()), "files": files})
    try:
        for i, rel in enumerate(files, 1):
            _put(os.path.join(work, "new", rel), os.path.join(root, rel))
            tell(i)
    except OSError as e:
        left = _undo(root, work, files[:i])
        if not left:
            os.remove(note)
        raise RuntimeError(f"не удалось заменить файл {rel}: {e.strerror or e}. " +
                           ("Вернул прежнюю версию — ScanHub работает как раньше." if not left else
                            "Часть прежних файлов вернуть не вышло — перезапусти ScanHub, он попробует ещё раз.")) from None
    os.remove(note)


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
        files = [f for f in d["files"] if not os.path.isabs(f) and ":" not in f and ".." not in re.split(r"[\\/]", f)]
    except (KeyError, TypeError):
        return False
    for n in range(4):                                 # файл бывает занят секунду-другую (антивирус, прежнее окно)
        left = _undo(root, work, files)
        if not left:
            break
        time.sleep(1)
    if left:
        return False                                   # вернулось не всё: копия цела, повторим при следующем запуске
    os.remove(note)
    return True
