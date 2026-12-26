"""Правила (traits) Atomdrift Scan — без папки testdata.

Atomdrift сам обновляет правила раз в сутки: скачивает архив ~170 МБ и распаковывает его целиком, вместе с testdata —
там ~6 000 файлов для его собственных тестов, из них ~1 400 настоящих образцов вредоносов (DOS-вирусы, веб-шеллы,
кейлоггеры). Defender и Malwarebytes находят их и поднимают тревогу «Virus:DOS/…». Поэтому ScanHub обновляет правила
сам: сверяет SHA-256 архива с манифестом, распаковывает его из памяти и пропускает testdata, а Atomdrift запускает
только с --no-update. Модели ИИ (без образцов) до версии 3 обновлял сам Atomdrift (update-rules --models-only). В третьей
этой команды нет, а старые модели ей не подходят («cut_space is None…»), поэтому модели тоже ставим сами: см. models().
"""
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import time
import tomllib
import urllib.request

BASE = "https://updates.atomdrift.org/cleave/"
UA = {"User-Agent": "ScanHub/1.0 (atomscan traits updater)"}     # без своей подписи сервер отвечает 403
SKIP = {"testdata"}
# отдельные файлы правил, в которых антивирусы видят вредонос (в правиле — пример вредоносной команды). Их не распаковываем:
# иначе Defender удаляет файл и показывает тревогу при каждом обновлении. Список пополняется сам (см. _learn).
KNOWN_FLAGGED = {"objectives/command-and-control/dropper/delivery/url-shortcut/windows.yaml"}
FINDING = re.compile(r"^\s*(HOSTILE|SUSPECT)\[\d+%\]")


def crashed(lines):
    """Atomdrift упал сам (битое правило, нет модели) и ничего не проверил. Код выхода у него тот же — 1, что и при находке,
    поэтому отличаем по тексту: есть «Error:»/«Caused by:» и нет ни одной строки с результатом по файлу."""
    lines = [str(l) for l in lines]
    err = any(l.strip().startswith("Error:") or l.strip() == "Caused by:" for l in lines)
    return err and not any(FINDING.match(l) or l.startswith("{") for l in lines)


CRASH_NOTE = ("[ScanHub] Atomdrift не смог загрузить свои правила и ничего не проверил — это сбой самого сканера, а не находка. "
              "Обычно помогает обновить Atomdrift в его карточке.")

ROOT = os.path.join(os.environ.get("APPDATA") or os.path.expanduser(r"~\AppData\Roaming"), "atomdrift", "cleave")
TRAITS = os.path.join(ROOT, "traits")
MARK = ".cleave-rules.toml"
STAMP = os.path.join(ROOT, ".scanhub-checked")
SCAN_BASE = "https://updates.atomdrift.org/scan/"
MODELS = os.path.join(os.path.dirname(ROOT), "scan", "models", "azoth")
MODELS_MARK = ".scan-models.toml"
FLAGGED = os.path.join(ROOT, ".scanhub-flagged.txt")
STALE = 24 * 3600
NO_WINDOW = 0x08000000


def local():
    try:
        with open(os.path.join(TRAITS, MARK), "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError):
        return {}


def purge_testdata():
    """Убрать образцы, если они уже на диске (их распаковал сам Atomdrift). True — что-то удалили."""
    p = os.path.join(TRAITS, "testdata")
    if not os.path.isdir(p):
        return False
    shutil.rmtree(p, ignore_errors=True)
    return True


def flagged():
    try:
        with open(FLAGGED, encoding="utf-8") as f:
            return KNOWN_FLAGGED | {l.strip() for l in f if l.strip()}
    except OSError:
        return set(KNOWN_FLAGGED)


def _learn(tmp, written):
    """Файлы, которые антивирус удалил сразу после распаковки, — запомнить и больше не распаковывать."""
    time.sleep(3)
    gone = [n for n in written if not os.path.exists(os.path.join(tmp, *n.split("/")))]
    if gone:
        with open(FLAGGED, "a", encoding="utf-8") as f:
            f.writelines(n + "\n" for n in gone)
    return gone


def _get(url, timeout):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()


def _touch(path, exe=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%dT%H:%M:%S") + " " + _tag(exe))


def _tag(exe):
    """Версия сканера из пути: …/atomscan/v3.4.2/atomscan.exe → v3.4.2"""
    m = re.search(r"v\d+\.\d+\.\d+[\w.-]*", exe or "")
    return m.group(0) if m else ""


def due(exe=None):
    """Пора ли проверить обновления: раз в сутки или сразу, как обновился сам сканер — новой версии нужны свои модели."""
    if not local() or not os.path.exists(STAMP) or time.time() - os.path.getmtime(STAMP) > STALE:
        return True
    try:
        with open(STAMP, encoding="utf-8") as f:
            return bool(_tag(exe)) and f.read().partition(" ")[2] != _tag(exe)
    except OSError:
        return True


def models(emit, exe):
    """Модели ИИ для третьей версии Atomdrift: ~50 МБ, с проверкой SHA-256. True — поставили новые."""
    ver = _tag(exe).lstrip("v")
    man = tomllib.loads(_get(SCAN_BASE + "versions.toml", 30).decode("utf-8"))
    key = (man.get("stable") or {}).get(ver) or man["latest"]
    art = man["artifacts"][key]
    try:
        with open(os.path.join(MODELS, MODELS_MARK), "rb") as f:
            if str(tomllib.load(f).get("commit", "")).startswith(key):
                return False
    except (OSError, ValueError):
        pass
    emit(f"[ScanHub] скачиваю модели Atomdrift от {art['date']} (~50 МБ)…")
    data = _get(SCAN_BASE + art["file"], 900)
    if hashlib.sha256(data).hexdigest() != art["sha256"]:
        raise RuntimeError("контрольная сумма моделей Atomdrift не совпала — не устанавливаю")
    tmp, old = MODELS + ".new", MODELS + ".old"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:zst") as tf:
        for m in tf:
            if m.isfile() or m.isdir():
                tf.extract(m, tmp, filter="data")
    src = f"stable:{ver}" if ver in (man.get("stable") or {}) else "latest"
    with open(os.path.join(tmp, MODELS_MARK), "w", encoding="utf-8") as f:
        f.write(f'commit = "{art["commit"]}"\ndate = "{art["date"]}"\nsource = "{src}"\nversion = "{ver}"\n')
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(MODELS):
        os.replace(MODELS, old)
    try:
        os.replace(tmp, MODELS)
    except OSError:
        if os.path.isdir(old) and not os.path.isdir(MODELS):
            os.replace(old, MODELS)                           # прежние модели возвращаем на место
        raise
    shutil.rmtree(old, ignore_errors=True)
    emit("[ScanHub] модели Atomdrift обновлены")
    return True


def update(emit=lambda s: None, exe=None, version="", force=False):
    """Обновить правила и модели, если пора (не чаще раза в сутки). Возвращает коммит установленных правил."""
    if purge_testdata():
        emit("[ScanHub] убрал образцы вирусов из правил Atomdrift (testdata) — они нужны только для его тестов")
    cur = local()
    if not force and not due(exe) and cur.get("source") in ("stable", "latest-v2"):
        return cur.get("commit")
    third = (_ver(exe) or (0,))[0] >= 3
    if third:
        try:
            models(emit, exe)
        except Exception as e:                                # правила всё равно обновим, а завтра попробуем снова
            emit(f"[ScanHub] модели Atomdrift не обновились: {e}")
    elif exe:
        try:                                                  # модели ИИ и фильтры известных файлов — образцов в них нет
            subprocess.run([exe, "update-rules", "--models-only"], capture_output=True, timeout=300,
                           creationflags=NO_WINDOW, env={**os.environ, "NO_COLOR": "1"})
        except (OSError, subprocess.SubprocessError):
            pass
    man = tomllib.loads(_get(BASE + "versions.toml", 30).decode("utf-8"))
    key, src = pick_rules(man, exe)
    art = man["artifacts"][key]
    if cur.get("commit") == art["commit"] and cur.get("source") == src:
        _touch(STAMP, exe)
        return cur["commit"]
    if cur.get("commit") == art["commit"]:                    # те же правила, но выбраны по-новому — только пометить
        _rewrite_mark(cur, src)
        _touch(STAMP, exe)
        return cur["commit"]
    emit(f"[ScanHub] скачиваю правила Atomdrift {key} от {art['date']} (~170 МБ, без образцов вирусов)…")
    data = _get(BASE + art["file"], 900)
    if hashlib.sha256(data).hexdigest() != art["sha256"]:
        raise RuntimeError("контрольная сумма архива правил Atomdrift не совпала — не устанавливаю")
    tmp, old = TRAITS + ".new", TRAITS + ".old"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    skip_files, written = flagged(), []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:zst") as tf:
        for m in tf:
            name = m.name.lstrip("./")
            if name.split("/")[0] in SKIP or name in skip_files:
                continue
            tf.extract(m, tmp, filter="data")
            if m.isfile():
                written.append(name)
    gone = _learn(tmp, written)
    if gone:
        emit(f"[ScanHub] антивирус удалил файлов правил: {len(gone)} — при следующих обновлениях они пропускаются")
    with open(os.path.join(tmp, MARK), "w", encoding="utf-8") as f:
        f.write(f'commit = "{art["commit"]}"\ndate = "{art["date"]}"\nsource = "{src}"\n'
                f'version = "{version or cur.get("version") or ""}"\n')
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(TRAITS):
        os.replace(TRAITS, old)
    try:
        os.replace(tmp, TRAITS)
    except OSError:
        if os.path.isdir(old) and not os.path.isdir(TRAITS):
            os.replace(old, TRAITS)                           # прежние правила остаются рабочими
        raise
    shutil.rmtree(old, ignore_errors=True)
    _touch(STAMP, exe)
    emit(f"[ScanHub] правила Atomdrift обновлены: {key}")
    if exe:
        warm(exe)
    return art["commit"]


def _rewrite_mark(cur, src):
    try:
        with open(os.path.join(TRAITS, MARK), "w", encoding="utf-8") as f:
            f.write("\n".join(f'{k} = "{v}"' for k, v in
                              (("commit", cur.get("commit", "")), ("date", cur.get("date", "")),
                               ("source", src), ("version", cur.get("version", "")))) + "\n")
    except OSError:
        pass


def _ver(v):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def pick_rules(man, exe):
    """Какие правила ставить. Самые свежие («latest») пишутся под новую бету Atomdrift и ломают стабильный сканер
    (его движок не знает новых функций YARA — «unknown identifier uint64»). Поэтому берём правила, которые автор
    указал для версии сканера в [stable]; если для неё записи нет — для ближайшей более старой версии той же серии."""
    stable = man.get("stable") or {}
    found = re.search(r"v\d+\.\d+\.\d+", exe or "")
    mine = _ver(found.group(0)) if found else None
    if mine and mine[0] >= 3:                                 # с третьей версии номера в списке — это номера движка правил, а не сканера
        return man["latest"], "latest-v2"
    if mine:
        same = [(_ver(k), k) for k in stable if _ver(k) and _ver(k)[0] == mine[0] and _ver(k) <= mine]
        if same:
            k = stable[max(same)[1]]
            if k in man.get("artifacts", {}):
                return k, "stable"
    return man["latest"], "latest-v2"


def warm(exe):
    """Первый запуск после обновления правил разбирает их ~1–3 минуты (дальше — из кэша, ~6 с). Делаем это сразу в фоне,
    чтобы задержка не выпала на проверку, которую ждёт человек."""
    probe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    try:
        subprocess.Popen([exe, "--no-update", probe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=NO_WINDOW, env={**os.environ, "NO_COLOR": "1"})
    except OSError:
        pass
