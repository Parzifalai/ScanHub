"""Запуск служебных команд Windows без сюрпризов: с пределом времени и без чужих модулей PowerShell.

Подключается раньше всех: убирает из окружения PSModulePath. Если ScanHub запущен из PowerShell 7, эта переменная ведёт
в папки PowerShell 7, и Windows PowerShell 5.1 не может загрузить свои же модули — например, проверку цифровых подписей.
Без переменной Windows PowerShell берёт правильные пути сам."""
import json
import os
import shutil
import subprocess

NO_WINDOW = 0x08000000
os.environ.pop("PSModulePath", None)
UTF8 = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "


def run(cmd, timeout=60, **kw):
    """Как subprocess.run с захватом вывода, но зависшая или отсутствующая команда даёт код -1, а не вечное ожидание."""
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
                shutil.copy2(bak, bak + ".back")
                _put(bak + ".back", dst)
            elif os.path.exists(dst):              # файла раньше не было
                os.remove(dst)
        except OSError:
            left.append(rel)
    return left


def swap_files(root, work, files, tell=lambda n: None):
    """Новые файлы лежат в work\\new. Сначала копируем в work\\old всё, что заменим, и только потом меняем файлы по одному;
    если хоть один не встал — возвращаем прежние. Список лежит в work\\swap.json: если питание пропало посреди замены,
    следующий запуск ScanHub сам вернёт прежнюю версию (recover_update)."""
    files = sorted(files, key=lambda r: r.lower() == "scanhub.py")        # главный файл — последним
    for rel in files:
        dst = os.path.join(root, rel)
        if os.path.exists(dst):
            bak = os.path.join(work, "old", rel)
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            shutil.copy2(dst, bak)
    note = os.path.join(work, "swap.json")
    save_json(note, {"pid": os.getpid(), "files": files})
    try:
        for i, rel in enumerate(files, 1):
            _put(os.path.join(work, "new", rel), os.path.join(root, rel))
            tell(i)
    except OSError as e:
        left = _undo(root, work, files)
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
        import psutil
        if d["pid"] != os.getpid() and "python" in psutil.Process(d["pid"]).name().lower():
            return False                               # замена идёт прямо сейчас
    except Exception:
        pass
    if _undo(root, work, d["files"]):
        return False                                   # вернулось не всё: копия цела, повторим при следующем запуске
    os.remove(note)
    return True
