"""ScanHub — личный центр антивирусов и сканеров.

Запуск:  pythonw scanhub.py            (сервер + окно)
         python  scanhub.py --update-all  (проверить и поставить обновления, без окна)
"""
import base64
import ctypes
import sys

VERSION = "2.6.1"
# репозиторий на GitHub (владелец/имя), где выходят новые версии ScanHub; пусто — проверка обновлений ScanHub выключена
UPDATE_REPO = "Parzifalai/ScanHub"
# встроенный Python этой версии ScanHub: номер и SHA-256 архива с python.org. Его ставит обновление, а сборка архива сверяет с ним свой
PY_EMBED = ("3.14.11", "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964")

def windows_lang():
    """Язык интерфейса Windows: «ru» для русской, «en» для остальных (первый запуск ScanHub — на языке системы)."""
    try:
        return "ru" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x19 else "en"
    except (AttributeError, OSError):
        return "ru"


MIN_PY = (3, 12)          # проверено запуском на Python 3.12.10 (портативная сборка ScanHub идёт со своим Python 3.14)
if sys.version_info < MIN_PY or sys.platform != "win32":
    # pythonw не показывает ошибок — без этого окна ScanHub на старом Python просто молча не открылся бы
    ru = sys.platform != "win32" or windows_lang() == "ru"
    msg = (f"ScanHub нужен Python 3.12 или новее для Windows, а запущен Python {sys.version.split()[0]}.\n\n"
           "Проще всего скачать портативный ScanHub-Windows.zip — в нём Python уже есть. Или поставь Python с python.org "
           "(при установке отметь «Add python.exe to PATH») и выполни:\npip install -r requirements.txt") if ru else (
           f"ScanHub needs Python 3.12 or newer for Windows, but this is Python {sys.version.split()[0]}.\n\n"
           "The easiest way is the portable ScanHub-Windows.zip — Python is already inside. Or install Python from python.org "
           "(tick \"Add python.exe to PATH\") and run:\npip install -r requirements.txt")
    if sys.platform == "win32":
        ctypes.windll.user32.MessageBoxW(None, msg, "ScanHub", 0x10)
    sys.exit(msg)

import os

# модули приложения — только из его папки (процесс администратора запускается с -I: без текущей папки и переменных PYTHON*)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import quiet  # noqa: E402  — раньше остальных: чистит окружение для Windows PowerShell

if __name__ == "__main__" and "--elevated-b64" not in sys.argv and quiet.recover_update(os.path.dirname(os.path.abspath(__file__))):
    # Прошлое обновление оборвалось, прежние файлы вернулись. Перезапускаемся до загрузки остальных модулей:
    # старые и новые файлы вперемешку могли бы и не загрузиться
    import subprocess
    again = [sys.executable, os.path.abspath(__file__), *sys.argv[1:]]
    if "--update-all" in sys.argv:                 # запуск из консоли или планировщика: ждём и отдаём код
        sys.exit(subprocess.call(again))
    subprocess.Popen(again, close_fds=True, creationflags=0x08000000)
    sys.exit(0)

import fnmatch
import glob
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import winreg
import webbrowser
import zipfile
from datetime import datetime
from email.utils import parsedate_to_datetime

import aiview
import atomtraits
import dieinfo
import starts
import hwcheck
import gaps
import live
import services
import chats

try:
    import metrics
    import system
    import deepscan
    import pcclean
    import tweaks
    import uninstall
    import diag
    import alerts
    import ultra
except ImportError:          # нет psutil — разделы «Ресурсы» и «Система» не работают
    metrics = system = deepscan = pcclean = tweaks = uninstall = diag = alerts = ultra = None
import polygon
import sandbox
import vet
import yarascan
import intel
import assistant
import report
import ultra_report

ROOT = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(ROOT, "registry")
APPS = os.path.join(ROOT, "apps")
DATA = os.path.join(ROOT, "data")
LOGS = os.path.join(DATA, "logs")
STATE_FILE = os.path.join(DATA, "state.json")
HISTORY_FILE = os.path.join(DATA, "history.json")
CONFIG_FILE = os.path.join(DATA, "config.json")
UI_FILE = os.path.join(ROOT, "ui", "index.html")

HOST, PORT = "127.0.0.1", 8765
# токен окна — новый при каждом запуске и только в памяти: прочитать его из файла никакая программа не сможет.
# Окно после перезапуска сервера получает «bad token» и перезагружается само — с новым токеном в странице.
TOKEN = secrets.token_hex(16)
try:
    os.remove(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "token"))   # от старых версий
except OSError:
    pass
CHECK_EVERY = 6 * 3600          # как часто проверять обновления, пока приложение открыто
IDLE_EXIT = 600                 # закрыть сервер, если окно закрыто 10 минут и ничего не идёт (свёрнутое окно Edge может молчать минутами)
NO_WINDOW = 0x08000000          # CREATE_NO_WINDOW
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

for d in (APPS, DATA, LOGS):
    os.makedirs(d, exist_ok=True)

lock = threading.RLock()
jobs = {}            # id -> dict
busy = {}            # tool id -> "install"/"update" текст
last_ping = time.time()


# ---------------------------------------------------------------- хранилище

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
    for i in range(20):                    # файл на миг держит антивирус или чтение из другого потока: ждём, а не теряем запись
        try:
            return os.replace(tmp, path)
        except PermissionError:
            if i == 19:
                raise
            time.sleep(0.05)


SECRET_KEYS = ("virustotal_key", "filescan_key", "metadefender_key", "hybrid_key", "bazaar_key", "github_token", "gemini_key", "deepseek_key",
               "anthropic_key", "openai_key", "openrouter_key")
AI_KEYS = ("gemini_key", "deepseek_key", "anthropic_key", "openai_key", "openrouter_key")


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    """Шифрование Windows (DPAPI) для учётной записи: расшифровать может только этот пользователь на этом компьютере.
    Копия config.json на другом ПК или в резервной копии бесполезна."""
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    src, out = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(src), None if not protect else "ScanHub", None, None, None, 0x1, ctypes.byref(out))   # 0x1 — без окон
    if not ok:
        raise OSError("DPAPI: не удалось " + ("зашифровать" if protect else "расшифровать"))
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def seal(value):
    import base64
    return "dpapi:" + base64.b64encode(_dpapi(value.encode("utf-8"), True)).decode() if value else ""


def unseal(value):
    import base64
    if not (isinstance(value, str) and value.startswith("dpapi:")):
        return value or ""
    try:
        return _dpapi(base64.b64decode(value[6:]), False).decode("utf-8")
    except Exception:
        return ""                     # файл с другого ПК или другой учётной записи — ключ нужно ввести заново


VOLUME = [None]                                            # громкость Sandbox: спрашиваем несколько раз в секунду, поэтому помним


def sandbox_volume():
    if VOLUME[0] is None:
        try:
            VOLUME[0] = max(0, min(100, int(load_json(CONFIG_FILE, {}).get("sandbox_volume", 30))))
        except (TypeError, ValueError, AttributeError):
            VOLUME[0] = 30
    return VOLUME[0]


def config():
    cfg = {"github_token": "", "check_every_hours": 6, "virustotal_key": "", "filescan_key": "", "metadefender_key": "", "hybrid_key": "", "bazaar_key": "",
           "gemini_key": "", "deepseek_key": "", "ai_provider": "", "ai_model": "", "ai_files": "meta", "report_url": "", "lang": windows_lang(),
           "alerts_on": True,
           "vt_files": 8, "fs_files": 20, "smart_mb": 100, "folder_full": False, "send_missing": False, "sandbox_auto": True, "sandbox_volume": 30}
    raw = load_json(CONFIG_FILE, {})
    cfg.update(raw)
    for k in SECRET_KEYS:
        cfg[k] = unseal(cfg.get(k))
    if any(raw.get(k) and not str(raw[k]).startswith("dpapi:") for k in SECRET_KEYS):
        try:                          # ключи от старых версий лежали открытым текстом — шифруем при первом чтении
            with lock:
                c = load_json(CONFIG_FILE, {})
                for k in SECRET_KEYS:
                    if c.get(k) and not str(c[k]).startswith("dpapi:"):
                        c[k] = seal(c[k])
                save_json(CONFIG_FILE, c)
        except Exception as e:                # ключ остался незашифрованным — об этом должен узнать автор
            report.record("шифрование ключей в настройках", e)
    return cfg


def state():
    return load_json(STATE_FILE, {"tools": {}, "last_check": None})


def tool_state(st, tid):
    return st["tools"].setdefault(tid, {})


def registry():
    tools = []
    for path in sorted(glob.glob(os.path.join(REGISTRY, "*.json"))):
        m = load_json(path, None)
        if m and m.get("id"):
            tools.append(m)
    return tools


def manifest(tid):
    for m in registry():
        if m["id"] == tid:
            return m
    raise KeyError(f"нет инструмента {tid}")


def now():
    return datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------- GitHub

def http_get(url, accept="application/vnd.github+json"):
    headers = {"User-Agent": "ScanHub", "Accept": accept}
    tok = config().get("github_token")
    pu = urllib.parse.urlparse(url)
    if tok and pu.scheme == "https" and pu.hostname == "api.github.com":    # токен — только самому GitHub
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    return urllib.request.urlopen(req, timeout=60)


def gh_json(path):
    with http_get("https://api.github.com" + path) as r:
        return json.load(r)


def latest_release(m, skip=()):
    """Самый свежий релиз (не pre-release), кроме версий из skip — их придержала проверка VirusTotal."""
    src = m["source"]
    pattern = re.compile(src["asset"], re.I)
    rel = asset = None
    for r in gh_json(f"/repos/{m['repo']}/releases?per_page=10"):
        if r.get("draft") or r.get("prerelease") or r["tag_name"] in skip:
            continue
        a = next((a for a in r.get("assets", []) if pattern.search(a["name"])), None)
        if a:
            rel, asset = r, a
            break
    if not asset:
        raise RuntimeError(f"в релизах нет файла под шаблон {src['asset']}")
    sums = None
    if src.get("checksums"):
        # имя файла сумм — точное или шаблон (у TruffleHog в нём есть версия: trufflehog_3.99.2_checksums.txt)
        sums = next((a for a in rel["assets"] if a["name"] == src["checksums"] or re.fullmatch(src["checksums"], a["name"])), None)
    return {"version": rel["tag_name"], "date": rel.get("published_at"), "asset": asset, "sums": sums,
            "notes": (rel.get("body") or "")[:4000], "url": rel.get("html_url")}


def latest_commit(m):
    src = m["source"]
    branch = src.get("branch") or gh_json(f"/repos/{m['repo']}")["default_branch"]
    c = gh_json(f"/repos/{m['repo']}/commits/{branch}")
    return {"version": c["sha"][:7], "date": c["commit"]["committer"]["date"], "branch": branch,
            "sha": c["sha"], "notes": c["commit"]["message"][:2000],
            "url": f"https://github.com/{m['repo']}/commit/{c['sha']}"}


def latest_direct(m):
    """Файл по прямой ссылке: версия = дата Last-Modified на сервере."""
    url = m["source"]["url"]
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0 ScanHub"})
    with _author_site(lambda: urllib.request.urlopen(req, timeout=60)) as r:
        lm = r.headers.get("Last-Modified")
        size = int(r.headers.get("Content-Length") or 0)
    when = parsedate_to_datetime(lm).astimezone() if lm else datetime.now()
    return {"version": when.strftime("%Y-%m-%d %H:%M"), "date": when.isoformat(timespec="seconds"),
            "size": size, "url": m.get("homepage") or url, "notes": ""}


def latest(m):
    t = m["source"]["type"]
    if t == "github-release":
        return latest_release(m)
    if t == "github-source":
        return latest_commit(m)
    if t == "direct":
        return latest_direct(m)
    return None


def authenticode(path):
    """Цифровая подпись exe: (статус, владелец сертификата — CN и O).
    UnknownError бывает и у настоящих подписей без интернета (не проверить отзыв), и у самодельных сертификатов.
    Поэтому при UnknownError цепочка строится заново без проверки отзыва: дошла до доверенного корня — «ValidOffline»,
    единственная беда — срок сертификата — «Expired», иначе (самоподписанный «CN=Doctor Web» и т. п.) — «Untrusted».
    «NoAnswer» — Windows не смогла проверить подпись: это не значит, что с файлом что-то не так."""
    ps = ("$s = Get-AuthenticodeSignature -LiteralPath $env:SCANHUB_ARG; $c = $s.SignerCertificate; $st = [string]$s.Status; "
          "if ($st -eq 'UnknownError' -and $c) { $ch = New-Object Security.Cryptography.X509Certificates.X509Chain; "
          "$ch.ChainPolicy.RevocationMode = 'NoCheck'; $st = if ($ch.Build($c)) { 'ValidOffline' } "
          "elseif (@($ch.ChainStatus | Where-Object { $_.Status -ne 'NotTimeValid' }).Count -eq 0) { 'Expired' } else { 'Untrusted' } }; "
          "$o = if ($c -and $c.Subject -match '(?:^|,\\s*)O=(\"[^\"]*\"|[^,]*)') { $matches[1].Trim('\"') } else { '' }; "
          "[pscustomobject]@{status=$st; signer=$(if ($c) { $c.GetNameInfo('SimpleName', $false) + ' / ' + $o } else { '' })} "
          "| ConvertTo-Json -Compress")
    for _ in range(2):                          # на медленном ПК первый запуск PowerShell может не уложиться в предел
        r = quiet.run(["powershell", "-NoProfile", "-Command", quiet.UTF8 + ps], timeout=180, env={**os.environ, "SCANHUB_ARG": path})
        try:
            d = json.loads(r.stdout.decode("utf-8", "replace"))
        except ValueError:
            continue
        if d.get("status"):
            return d["status"], d.get("signer") or ""
    return "NoAnswer", ""


def check_signer(m, path):
    """Сверить подписанта с манифестом. Valid — хорошо; UnknownError (цепочка не проверена) — с пометкой."""
    want = m["source"].get("signer")
    if not want:
        return None
    status, signer = authenticode(path)
    if status == "NoAnswer":
        raise RuntimeError("Windows не смогла проверить цифровую подпись файла — без проверки не ставлю. С самим файлом, скорее всего, всё в порядке: "
                           "закрой тяжёлые программы и попробуй ещё раз")
    if want.lower() not in signer.lower():
        raise RuntimeError(f"файл подписан не тем, кем нужно: «{signer or 'без подписи'}» ({status})")
    if status == "Expired":
        raise RuntimeError(f"автор ({want}) подписал эту сборку просроченным сертификатом, поэтому Windows ей не доверяет, и ScanHub её не ставит. "
                           "Подождём новую сборку; если программа нужна сейчас — скачай её с сайта автора сам")
    if status not in ("Valid", "ValidOffline"):
        raise RuntimeError(f"подпись {want} недействительна: {status}")
    return f"подпись {want}: {'действительна' if status == 'Valid' else 'действительна, отзыв сертификата не проверен (нет связи)'}"


def locate(tid):
    """Для антивирусов, которые скачиваются вручную: найти свежий файл по подписи в папках загрузок."""
    m = manifest(tid)
    f = m["source"]
    dirs = [os.path.expandvars(os.path.expanduser(d)) for d in f["search"]]
    dirs += [d for d in intel.download_folders() if d not in dirs]     # папки загрузок, выбранные в браузерах
    best = None
    for d in dirs:
        for p in glob.glob(os.path.join(d, "*.exe")):
            try:
                if os.path.getsize(p) < f.get("min_mb", 0) * 1024 * 1024:
                    continue
                mt = os.path.getmtime(p)
            except OSError:
                continue
            if best and mt <= best[0]:
                continue
            status, signer = authenticode(p)
            if f["signer"].lower() in signer.lower() and status in ("Valid", "ValidOffline"):
                best = (mt, p, status)
    if not best:
        raise RuntimeError("не нашёл скачанный файл в " + ", ".join(dirs))
    mt, p, status = best
    with lock:
        st = state()
        ts = tool_state(st, tid)
        ts.update(installed=datetime.fromtimestamp(mt).strftime("%Y-%m-%d %H:%M"), exe=p, path=os.path.dirname(p),
                  installed_at=datetime.fromtimestamp(mt).isoformat(timespec="seconds"), error=None,
                  verified=f"подпись {f['signer']}: " + ("действительна" if status == "Valid"
                                                         else "действительна, отзыв сертификата не проверен (нет связи)"))
        save_json(STATE_FILE, st)
    return p


# ---------------------------------------------------------------- Defender

def defender_block(path):
    """Если Defender заблокировал файл — вернуть имя угрозы."""
    ps = ("$p=$env:SCANHUB_ARG; Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | "
          "Where-Object { ($_.Resources -join ';') -match [regex]::Escape($p) } | "
          "Select-Object -First 1 | ForEach-Object { (Get-MpThreat -ThreatID $_.ThreatID).ThreatName }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True,
                             env={**os.environ, "SCANHUB_ARG": path},
                             text=True, timeout=60, creationflags=NO_WINDOW).stdout.strip()
        return out or None
    except Exception:
        return None


class DefenderBlocked(Exception):
    pass


# ---------------------------------------------------------------- установка

def _author_site(get):
    """Обратиться к сайту автора программы; отказ по стране или VPN — понятными словами."""
    try:
        return get()
    except urllib.error.HTTPError as e:
        if e.code in (403, 451):
            raise RuntimeError(f"сайт автора не отдаёт файл этому компьютеру (код {e.code}). Так бывает из-за страны или VPN: "
                               "попробуй позже или с другим подключением") from None
        raise


def download(url, dest, progress):
    with _author_site(lambda: http_get(url, accept="application/octet-stream")) as r, open(dest, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        while chunk := r.read(1 << 16):
            f.write(chunk)
            done += len(chunk)
            if total:
                progress(f"скачиваю {done * 100 // total}%")


def is_av_block(e):
    # 225 ERROR_VIRUS_INFECTED, 226 ERROR_VIRUS_DELETED; Python показывает их как Errno 22 / PermissionError
    return isinstance(e, PermissionError) or getattr(e, "winerror", None) in (225, 226)


def av_blocked(path):
    time.sleep(3)
    threat = defender_block(os.path.basename(path))
    return DefenderBlocked(f"{threat} — {os.path.basename(path)}" if threat
                           else f"файл {os.path.basename(path)} заблокирован (вероятно, антивирусом)")


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        if is_av_block(e):
            raise av_blocked(path)
        raise
    return h.hexdigest()


def extract(archive, name, dest):
    low = name.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest)
    elif low.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar")):
        with tarfile.open(archive) as t:
            t.extractall(dest, filter="data")
    else:
        shutil.copy2(archive, os.path.join(dest, name))
    # архив с одной папкой внутри — поднимаем содержимое на уровень выше
    items = os.listdir(dest)
    if len(items) == 1 and os.path.isdir(os.path.join(dest, items[0])):
        inner = os.path.join(dest, items[0])
        for x in os.listdir(inner):
            shutil.move(os.path.join(inner, x), dest)
        os.rmdir(inner)


class HeldBack(Exception):
    pass


VT_GATE = 5      # столько и больше срабатываний на VirusTotal — версию не ставим


def vt_gate(m, info, archive, exes, progress):
    """Перед установкой релиза с GitHub: спросить VirusTotal (если есть ключ) про архив и главный exe."""
    key = config().get("virustotal_key")
    if not key:
        return
    progress("сверяю с VirusTotal")
    files = [archive] + sorted(exes, key=lambda p: not fnmatch.fnmatch(os.path.basename(p).lower(),
                                                                       (m.get("exe") or "").lower()))[:1]
    vt = services.VirusTotal(key, lambda s: None, lambda: False)
    worst = 0
    for f in files:
        code, body = vt.call(f"/files/{services.sha256(f)}")
        if code == 200:
            stats = body["data"]["attributes"].get("last_analysis_stats", {})
            worst = max(worst, stats.get("malicious", 0))
    if worst >= VT_GATE:
        raise HeldBack(f"{info['version']}: {worst} антивирусов на VirusTotal считают файл вредоносным")


def clam_exe():
    try:
        return exe_path(manifest("clamav"), tool_state(state(), "clamav"))
    except Exception:
        return None


def install(tid, progress=lambda s: None, force=False):
    m = manifest(tid)
    suspect = bool(tool_state(state(), tid).get("blocked")) and not force      # антивирус её уже убирал: сначала проверяем сами
    vetted = None
    t = m["source"]["type"]
    if t in ("system", "service"):
        raise RuntimeError("этот инструмент ставить не нужно")
    if t == "manual":
        return locate(tid)
    held = tool_state(state(), tid).get("held", {}) if not force else {}
    info = latest_release(m, skip=set(held)) if t == "github-release" else latest(m)
    version = info["version"]
    target = os.path.join(APPS, tid, re.sub(r"[^\w.\-]", "_", version))
    tmp = tempfile.mkdtemp(prefix=f"{tid}-", dir=os.path.join(APPS))
    try:
        stage = os.path.join(tmp, "stage")
        os.makedirs(stage)
        if t == "github-release":
            a = info["asset"]
            file = os.path.join(tmp, a["name"])
            progress("скачиваю")
            download(a["browser_download_url"], file, progress)
            progress("проверяю контрольную сумму")
            got = sha256(file)
            want = (a.get("digest") or "").removeprefix("sha256:")
            if info["sums"]:
                sums_file = os.path.join(tmp, "SUMS")
                download(info["sums"]["browser_download_url"], sums_file, lambda s: None)
                for line in open(sums_file, encoding="utf-8", errors="replace"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[-1].lstrip("*") == a["name"]:
                        if want and want != parts[0].lower():
                            raise RuntimeError("SHA256SUMS и GitHub дают разные суммы")
                        want = parts[0].lower()
            if want and got != want:
                raise RuntimeError(f"контрольная сумма не совпала: {got} ≠ {want}")
            checked = "SHA-256 сверена с GitHub" if want else None
            progress("распаковываю")
            extract(file, a["name"], stage)
        elif t == "direct":
            name = m["source"].get("filename") or os.path.basename(urllib.parse.urlparse(m["source"]["url"]).path)
            file = os.path.join(tmp if name.lower().endswith(".zip") else stage, name)
            progress("скачиваю")
            download(m["source"]["url"], file, progress)
            sha256(file)
            if name.lower().endswith(".zip"):
                progress("распаковываю")
                extract(file, name, stage)
                file = next((p for p in glob.glob(os.path.join(stage, "**", "*.exe"), recursive=True)
                             if fnmatch.fnmatch(os.path.basename(p).lower(), (m.get("exe") or "*.exe").lower())), file)
            progress("проверяю подпись (Defender сканирует новый файл — бывает несколько минут)")
            checked = check_signer(m, file)
        else:  # github-source
            file = os.path.join(tmp, "src.zip")
            progress("скачиваю исходники")
            download(f"https://api.github.com/repos/{m['repo']}/zipball/{info['sha']}", file, progress)
            checked = None
            progress("распаковываю")
            extract(file, "src.zip", stage)
        # проверить, что Defender не съел распакованное
        exes = glob.glob(os.path.join(stage, "**", "*.exe"), recursive=True)
        for exe in exes:
            sha256(exe)
        if t == "github-release" and not force:
            vt_gate(m, info, file, exes, progress)
        if suspect:
            cfg = config()
            vetted = {"version": version, "by": vet.check(m, stage, cfg, clam_exe(), cfg["sandbox_auto"], progress), "at": now()}
        if os.path.exists(target):
            shutil.rmtree(target)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.move(stage, target)
        carry_data(m, tool_state(state(), tid).get("path"), target)
        if m.get("setup"):
            progress("подготовка")
            try:
                run_setup(m, target)
            except Exception:
                shutil.rmtree(target, ignore_errors=True)
                raise
    except OSError as e:
        if is_av_block(e) or (e.errno == 22 and e.filename):
            blocked = av_blocked(e.filename or tid)
            if is_av_block(e) or "заблокирован (вероятно" not in str(blocked):
                raise blocked
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    with lock:
        st = state()
        ts = tool_state(st, tid)
        prev = ts.get("path")
        ts.update(installed=version, path=target, installed_at=now(), latest=version,
                  verified=checked, blocked=None, error=None, exe=None, vetted=vetted)
        save_json(STATE_FILE, st)
    # оставить одну предыдущую версию для отката, остальные удалить
    keep = {target, prev}
    for d in glob.glob(os.path.join(APPS, tid, "*")):
        if d not in keep:
            shutil.rmtree(d, ignore_errors=True)
    return version


def carry_data(m, old, new):
    """Скачанные базы лежат в папке версии: при обновлении копируем их в новую, иначе сканер молча остался бы без баз."""
    for name in m.get("carry", ()):
        a, b = os.path.join(old or "", name), os.path.join(new, name)
        if old and os.path.normcase(old) != os.path.normcase(new) and os.path.isdir(a) and not os.path.exists(b):
            try:
                shutil.copytree(a, b, ignore=shutil.ignore_patterns("tmp*"))
            except (OSError, shutil.Error) as e:            # не скопировалось: базы просто скачаются заново
                shutil.rmtree(b, ignore_errors=True)
                report.record("перенос баз при обновлении", e)


def run_setup(m, d):
    for cmd in m["setup"]:
        cmd = [os.path.expandvars(c.replace("{dir}", d).replace("{python}", sys.executable.replace("pythonw", "python"))) for c in cmd]
        r = quiet.run(cmd, timeout=1800, cwd=d, text=True)
        if r.returncode:
            raise RuntimeError(f"подготовка упала: {' '.join(cmd)}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")


def install_async(tid, verb="установка", force=False):
    def work():
        try:
            for attempt in range(4):
                try:
                    install(tid, lambda s: busy.__setitem__(tid, f"{verb}: {s}"), force=force)
                    break
                except (HeldBack, DefenderBlocked) as e:
                    m = manifest(tid)
                    if isinstance(e, DefenderBlocked):
                        # Defender заблокировал этот релиз — пробуем предыдущий (он тоже пройдёт Defender и VirusTotal)
                        if m["source"]["type"] != "github-release" or force:
                            raise
                        ver = latest_release(m, skip=set(tool_state(state(), tid).get("held", {})))["version"]
                        reason = f"{ver}: Defender — {e}"
                    else:
                        ver, reason = str(e).split(":")[0], str(e)
                    with lock:
                        st = state()
                        tool_state(st, tid).setdefault("held", {})[ver] = reason
                        save_json(STATE_FILE, st)
                    if attempt == 3:
                        if isinstance(e, DefenderBlocked):
                            raise
                        raise RuntimeError("все свежие версии подозрительны на VirusTotal") from e
        except DefenderBlocked as e:
            with lock:
                st = state()
                tool_state(st, tid).update(blocked=str(e), error=None)
                save_json(STATE_FILE, st)
        except Exception as e:
            with lock:
                st = state()
                tool_state(st, tid)["error"] = f"{verb}: {e}"
                save_json(STATE_FILE, st)
        finally:
            busy.pop(tid, None)
    if tid in busy:
        return False
    busy[tid] = verb
    threading.Thread(target=work, daemon=True).start()
    return True


def bring_back():
    """Сканер, который убрал антивирус: один раз на версию скачать заново, проверить своими движками и вернуть."""
    if any(j["status"] == "running" for j in list(jobs.values())) or busy:
        return
    for tid, ts in list(state()["tools"].items()):
        try:
            m = manifest(tid)
        except Exception:                                  # такого сканера больше нет
            continue
        if not ts.get("blocked") or m["source"]["type"] != "github-release" or not auto_on(m, ts):
            continue
        ver = latest_release(m, skip=set(ts.get("held", {})))["version"]
        if ver in ts.get("returned", []):                  # уже возвращали, а его убрали снова: ждём новую версию
            continue
        with lock:
            st = state()
            tool_state(st, tid).setdefault("returned", []).append(ver)
            save_json(STATE_FILE, st)
        install_async(tid, "возвращаю")
        return                                             # по одному: проверка занимает несколько минут


def check_updates(auto=True):
    """Проверить все инструменты; при auto ставить обновления тем, у кого включено автообновление."""
    results = {}
    for m in registry():
        tid = m["id"]
        if m["source"].get("builtin") == "yara" and yarascan.installed():
            try:
                tag = yarascan.latest_forge(config().get("github_token") or None)[0]
                with lock:
                    st = state()
                    tool_state(st, tid).update(latest=tag, checked_at=now())
                    save_json(STATE_FILE, st)
                old = (yarascan.meta() or {}).get("version")
                if auto and tag != old and auto_on(m, tool_state(state(), tid)) and tid not in busy:
                    busy[tid] = "обновление правил"
                    def upd():
                        try:
                            yarascan.update_rules(lambda x: None, token=config().get("github_token") or None)
                        except Exception as e:
                            with lock:
                                st = state()
                                tool_state(st, tid)["error"] = f"обновление правил: {e}"
                                save_json(STATE_FILE, st)
                        finally:
                            busy.pop(tid, None)
                    threading.Thread(target=upd, daemon=True).start()
                results[tid] = tag
            except Exception as e:
                with lock:
                    st = state()
                    tool_state(st, tid)["check_error"] = str(e)
                    save_json(STATE_FILE, st)
            continue
        if m["source"]["type"] in ("system", "service", "manual", "builtin"):
            continue
        try:
            held = tool_state(state(), tid).get("held", {})
            info = latest_release(m, skip=set(held)) if m["source"]["type"] == "github-release" else latest(m)
            with lock:
                st = state()
                ts = tool_state(st, tid)
                ts.update(latest=info["version"], latest_date=info["date"], latest_url=info["url"],
                          latest_notes=info["notes"], checked_at=now())
                ts.pop("check_error", None)
                save_json(STATE_FILE, st)
            results[tid] = info["version"]
            if auto and ts.get("installed") and ts["installed"] != info["version"] and auto_on(m, ts):
                install_async(tid, "автообновление")
        except Exception as e:
            with lock:
                st = state()
                tool_state(st, tid)["check_error"] = str(e)
                save_json(STATE_FILE, st)
    with lock:
        st = state()
        st["last_check"] = now()
        save_json(STATE_FILE, st)
    return results


def updater_loop():
    while True:
        st = state()
        last = st.get("last_check")
        every = config().get("check_every_hours", 6) * 3600
        due = not last or (datetime.now() - datetime.fromisoformat(last)).total_seconds() > every
        if due:
            check_updates(auto=True)
        try:
            bring_back()
        except Exception as e:                             # нет связи: попробуем в следующий раз
            print("возврат сканера:", e)
        time.sleep(300)


# ---------------------------------------------------------------- запуск сканов

def auto_on(m, ts):
    return ts.get("auto_update", m.get("auto_update", True))


def exe_path(m, ts):
    if m["source"]["type"] == "builtin":
        return "builtin" if system else None
    if m["source"]["type"] == "service":
        return "service" if m["source"].get("nokey") or config().get(m["source"]["key"]) else None
    if ts.get("exe"):
        return ts["exe"] if os.path.isfile(ts["exe"]) else None
    if m["source"]["type"] == "system":
        p = os.path.expandvars(m["source"]["path"])
        return p if os.path.exists(p) else None
    d = ts.get("path")
    if not d or not os.path.isdir(d):
        return None
    if not m.get("exe"):
        return d
    for p in glob.glob(os.path.join(d, "**", "*"), recursive=True):
        if fnmatch.fnmatch(os.path.basename(p).lower(), m["exe"].lower()):
            return p
    return None


def build_cmd(m, mode, exe, target, install_dir):
    def sub(a):
        return (a.replace("{target}", target or "").replace("{exe}", exe)
                 .replace("{dir}", install_dir or "").replace("{data}", DATA).replace("{registry}", REGISTRY)
                 .replace("{python}", sys.executable.replace("pythonw", "python")))
    cmd = [sub(a) for a in mode.get("cmd", ["{exe}"] + mode.get("args", []))]
    return [c for c in cmd if c != ""]


def decode(b):
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            pass
    return b.decode("utf-8", "replace")


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _minersearch_verdict(t0, job):
    """Свежий отчёт MinerSearch (C:\\_MinerSearchLogs) → вердикт и строки итога в журнал проверки."""
    try:
        logs = sorted((p for p in glob.glob(os.path.join(deepscan.MS_LOGS, "MinerSearch_*.log")) if os.path.getmtime(p) >= t0 - 5),
                      key=os.path.getmtime)
        if not logs:
            why = deepscan.minersearch_why_not(job["lines"])
            job["lines"] += ["", why + " — отчёт не появился."]
            return ["error", why]
        raw = open(logs[-1], "rb").read()
        r = deepscan.parse_minersearch(raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace"))
        job["report"] = logs[-1]
        if not r["complete"] and not r["threats"]:
            why = deepscan.minersearch_why_not(job["lines"])
            job["lines"] += ["", f"{why}. Отчёт пустой или оборван: {logs[-1]}"]
            return ["error", why]
        job["lines"] += ["", f"Отчёт MinerSearch: {logs[-1]}"] + [f"⚠ {t}" for t in r["threats"][:20]] + [f"• {t}" for t in r["warn"][:10]]
        if r["threats"]:
            return ["threat", f"Найдено угроз: {len(r['threats'])}"]
        return ["suspicious", f"Предупреждений: {len(r['warn'])}"] if r["warn"] else ["clean", "Майнеров не найдено"]
    except (OSError, ValueError, KeyError):
        return None


def verdict(m, mode, code, lines=()):
    if m["id"] == "defender" and system.defender_code(code, lines) == -2:
        return ["error", "Defender не смог проверить"]
    if mode.get("count_regex"):
        found = [int(x) for l in lines for x in re.findall(mode["count_regex"], l)]
        if found:
            n = max(found)
            v = mode["count_verdict"] if n else mode.get("zero_verdict", ["clean", "Чисто"])
            return [v[0], v[1].replace("{n}", str(n))]
    table = {**m.get("exit_codes", {}), **mode.get("exit_codes", {})}
    v = table.get(str(code))
    if v:
        return v
    return ["clean", "Готово"] if code == 0 else ["error", f"Код выхода {code}"]


def _watch_clam(p, job, cmd):
    """ClamAV во время работы молчит. Но видно, сколько он прочитал с диска: пока читает — загружает базы, замолчал — проверяет файл."""
    db = next((x.split("=", 1)[1] for x in cmd if x.startswith("--database=")), "")
    try:
        # каждую базу он читает дважды: сначала сверяет подпись, потом загружает
        total = sum(os.path.getsize(os.path.join(db, f)) for f in os.listdir(db) if f.endswith((".cvd", ".cld"))) * 1.9 or 1
        proc = metrics.psutil.Process(p.pid)
    except Exception:
        return lambda: job.get("stop")
    seen = [0, time.time()]

    def look():
        box = job["live"]
        if box.get("stage") == "base":
            try:
                n = proc.io_counters().read_bytes
                if n > seen[0]:
                    seen[:] = [n, time.time()]
                elif n > total * 0.5 and time.time() - seen[1] > 7:      # прочитал и ещё несколько секунд раскладывает в памяти
                    box.update(stage="look", stage_at=time.time(), pct=None, been=[*(box.get("been") or []), "look"])
                    return job.get("stop")
                box["pct"] = min(1, n / total)
            except Exception:
                pass
        return job.get("stop")
    return look


_counted = {}
_counting = threading.Lock()


def folder_total(target):
    """Сколько в папке файлов всего, вместе с node_modules и .git: человек должен видеть, какую часть проверили."""
    with _counting:                                        # сканеры стартуют разом, а считать достаточно одному
        t, n = _counted.get(target, (0, 0))
        if time.time() - t > 60:
            n = sum(len(f) for _, _, f in os.walk(target, onerror=lambda e: None))
            _counted.clear()
            _counted[target] = time.time(), n
        return n


def taken_away():
    """Антивирус убрал уже поставленный сканер: так и пишем, а не «не установлен»."""
    for tid in ("atomscan", "clamav", "die", "hollowshunter", "minersearch"):
        _taken(tid)


def _taken(tid):
    try:
        m, ts = manifest(tid), tool_state(state(), tid)
        if m["source"]["type"] != "github-release" or not ts.get("installed") or ts.get("blocked") or not os.path.isdir(ts.get("path") or "") or exe_path(m, ts):
            return
        name = defender_block(ts["path"])
        if name:
            with lock:
                st = state()
                tool_state(st, tid)["blocked"] = f"{ts['installed']}: {name}"
                save_json(STATE_FILE, st)
    except Exception as e:
        report.record("проверка сканера", e)


def start_job(tid, mode_id, target, batch=None, full=False):
    m = manifest(tid)
    mode = next(x for x in m["modes"] if x["id"] == mode_id)
    st = state()
    ts = tool_state(st, tid)
    exe = exe_path(m, ts)
    if not exe:
        raise RuntimeError("нужен API-ключ (Настройки)" if m["source"]["type"] == "service"
                           else "инструмент не установлен")
    kind = mode.get("target")
    if kind in ("path", "folder") and not (target and os.path.exists(target)):
        raise RuntimeError("укажи существующий файл или папку")
    if kind == "file" and not (target and os.path.isfile(target)):
        raise RuntimeError("укажи файл (не папку)")
    if kind == "url" and not re.match(r"^https?://\S+$", target or ""):
        raise RuntimeError("укажи ссылку, начинающуюся с http:// или https://")
    is_service = m["source"]["type"] == "service"
    install_dir = None if is_service else (ts.get("path") or os.path.dirname(exe))
    cmd = [m["name"], mode["action"], target or ""] if is_service else build_cmd(m, mode, exe, target, install_dir)
    smart_note, listfile = None, None
    cfg_ = config()
    dropped = bool(target) and os.path.normpath(target).lower().startswith(DROP.lower())   # перетащенные файлы — все, без отбора
    full = bool(full or cfg_["folder_full"]) and not dropped
    count = None
    if batch and kind == "path" and target and os.path.isdir(target) and tid in ("clamav", "atomscan") and not full and not dropped:
        files, n_ok, n_all = smart_files(target, 3000 if tid == "clamav" else 200, cfg_["smart_mb"])
        count = len(files)
        smart_note = (f"[ScanHub] быстрая проверка папки: {len(files)} файлов из {n_all} — программы, библиотеки, скрипты, архивы и документы "
                      f"с макросами до {cfg_['smart_mb']} МБ" + (f" (самые важные из {n_ok} подходящих)" if n_ok > len(files) else "") +
                      ". Всю папку проверяет кнопка «Проверить все файлы» под итогом.")
        if tid == "clamav":
            listfile = os.path.join(DATA, f"list_{uuid.uuid4().hex[:8]}.txt")
            with open(listfile, "w", encoding="utf-8") as f:
                f.write("\n".join(files))
            cmd = [exe, f"--database={install_dir}\\database", "--infected", "--max-filesize=2000M", "--max-scansize=4000M",
                   f"--file-list={listfile}"]
        else:
            cmd = [exe, "--no-update", "path"] + files
        if not files:
            cmd = None
    if tid == "clamav" and cmd and batch and target and os.path.isdir(target):
        cmd = [x for x in cmd if x != "--infected"]          # пусть называет каждый файл: по ним видно, сколько уже проверено
    if tid == "clamav" and cmd and mode.get("multi"):      # пусть сам говорит, чего не досмотрел: без этого он молча пишет «чисто»
        cmd = [cmd[0], "--alert-encrypted=yes", "--alert-exceeds-max=yes", "--max-scantime=900000"] + list(cmd[1:])
    if tid == "atomscan" and cmd and mode_id != "version" and "--no-update" not in cmd:
        cmd = [cmd[0], "--no-update"] + list(cmd[1:])        # правила обновляет atomtraits — без образцов вирусов
    more = []                                              # батник: вместе с ним проверяем файлы, которые он запускает
    if batch and mode.get("multi") and target and os.path.isfile(target):
        more = [f["path"] for f in starts.read(target).get("files", [])]
        if more and tid == "clamav":
            cmd = list(cmd) + more
        elif more and tid == "atomscan":
            cmd = [exe, "--no-update", "path", target] + more
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "tool": tid, "tool_name": m["name"], "mode": mode_id, "mode_label": mode["label"],
           "target": target, "cmd": cmd, "started": now(), "finished": None, "status": "running",
           "code": None, "verdict": None, "lines": [], "batch": batch, "gui": bool(mode.get("gui")),
           "log": os.path.join(LOGS, f"{jid}.log"), "progress": None, "listfile": listfile,
           "live": {"stage": "start"}, "t0": time.time(), "size": None, "expect": None}
    if batch and mode.get("multi") and target and kind != "url" and os.path.isdir(target):
        job["count"] = {"n": count, "all": None}

        def measure():
            job["count"]["all"] = n = folder_total(target)
            if tid == "defender" or full and tid in ("clamav", "yara"):
                job["count"]["n"] = n
        threading.Thread(target=measure, daemon=True).start()
    if target and kind != "url" and os.path.isfile(target):
        job["size"] = os.path.getsize(target)
        if mode.get("multi") or tid == "sandbox" and mode_id == "path":
            job["expect"] = live.expect(tid, job["size"], load_json(HISTORY_FILE, []))
        if is_service and mode["action"] == "upload":      # долгая отправка идёт сама по себе: итог проверки её не ждёт, а в конце придёт уведомление
            job["bg"] = job["size"] / services.speed() > 180 if services.speed() else job["size"] > services.MAX_UPLOAD
    jobs[jid] = job
    if batch and mode.get("multi") and target and kind != "url":
        _opinion_start(batch, target)
    if smart_note:
        job["files"] = files                                   # для сводки: какие именно файлы проверены
        job["lines"].append(smart_note)
        if cmd is None:
            job["lines"].append("В папке нет файлов, которые стоит проверять этим сканером.")
            job.update(code=0, verdict=["clean", "Нечего проверять"], status="done", finished=now())
            finish_job(job)
            return job
        job["cmd"] = cmd[:8] + (["…"] if len(cmd) > 8 else [])

    if more and tid not in ("polygon", "sandbox"):
        job["lines"].append("Батник запускает другие файлы, проверяю и их: " + ", ".join(os.path.basename(f) for f in more))

    if m["source"]["type"] == "builtin":
        def work_builtin():
            emit = job["lines"].append
            live.use(job["live"])
            try:
                if m["source"]["builtin"] == "yara" and mode_id == "update":
                    meta = yarascan.update_rules(emit, token=config().get("github_token") or None)
                    code, v = 0, ["clean", f"Правила обновлены: {meta['rules']}"]
                elif m["source"]["builtin"] == "polygon":
                    code, v, job["found"] = polygon.job(mode_id, target, emit, lambda: job.get("stop"), job.setdefault("details", []),
                                                        progress=lambda x: job.__setitem__("progress", x))
                elif m["source"]["builtin"] == "sandbox":
                    code, v, job["found"] = sandbox.job(target, emit, lambda: job.get("stop"), job.setdefault("details", []), long=mode_id == "deep", volume=sandbox_volume)
                elif m["source"]["builtin"] in intel.BUILTINS:
                    code, v = intel.run(m["source"]["builtin"], mode_id, target, emit, lambda: job.get("stop"), job.setdefault("details", []))
                elif m["source"]["builtin"] == "yara":
                    code, v, found = yarascan.scan_target(target, emit, lambda: job.get("stop"), config(),
                                                          smart=(lambda t: smart_files(t, 3000, config()["smart_mb"]))
                                                          if batch and not full and not dropped else None,
                                                          progress=lambda x: job.__setitem__("progress", x), more=more)
                    job["found"] = [f for f in found if f["real"]]
                else:
                    code, v = system.signature_check(target, emit, job.setdefault("details", []))
                    for f in more:
                        if f.lower().endswith((".exe", ".dll", ".msi", ".com", ".scr")) and v[0] != "suspicious":
                            c2, v2 = system.signature_check(f, emit, job["details"])
                            code, v = (c2, v2) if v2[0] == "suspicious" else (code, v)
            except Exception as e:
                emit(f"[ScanHub] ошибка: {e}")
                code, v = 3, ["error", "Ошибка"]
            job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
            finish_job(job)
        job["cmd"] = [m["name"], mode["label"], target or ""]
        threading.Thread(target=work_builtin, daemon=True).start()
        return job

    if is_service:
        def work_service():
            live.use(job["live"])

            def emit(line):
                job["lines"].append(line)
                mm = re.match(r"^\[(\d+)/(\d+)\]", line)
                if mm:
                    job["progress"] = f"файл {mm.group(1)} из {mm.group(2)}"
            try:
                code, v = services.run(m["source"]["service"], mode["action"], config().get(m["source"].get("key") or "", ""),
                                       target, emit, lambda: job.get("stop"),
                                       limit=max(config()["vt_files" if m["source"]["service"] == "virustotal" else "fs_files"], FULL_ONLINE.get(tid, 0) if full else 0),
                                       details=job.setdefault("details", []), send_missing=bool(batch) and bool(config().get("send_missing")),
                                       progress=lambda t: job.update(progress=t))
                for f in more[:4]:                         # соседние файлы человек не выбирал: по ним уходит только отпечаток
                    if job.get("stop") or v[0] == "error":
                        break
                    emit(f"\nЕго запускает батник, сверяю только отпечаток: {os.path.basename(f)}")
                    c2, v2 = services.run(m["source"]["service"], mode["action"], config().get(m["source"].get("key") or "", ""), f, emit,
                                          lambda: job.get("stop"), limit=1, details=job["details"], send_missing=False)
                    if {"threat": 2, "suspicious": 1}.get(v2[0], 0) > {"threat": 2, "suspicious": 1}.get(v[0], 0):
                        code, v = c2, v2
            except Exception as e:
                job["lines"].append(f"[ScanHub] ошибка: {e}")
                code, v = 3, ["error", "Ошибка"]
            job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
            finish_job(job)
            if job.get("bg") and not job.get("stop"):
                d = (job.get("details") or [{}])[-1]
                hits = (d.get("positives") or 0) + (d.get("suspicious") or 0)
                _notify(f"{m['name']} ответил", f"{os.path.basename(target)}: " + (v[1] if code == 3 else
                        f"тревогу подняли {hits} из {d['total']}" if d.get("total") and hits else f"чисто у всех {d['total']}" if d.get("total") else v[1]))
        threading.Thread(target=work_service, daemon=True).start()
        return job

    if mode.get("console"):
        # интерактивные консольные программы — в своём окне терминала (при необходимости — от администратора)
        if mode.get("admin"):
            ps = ("$a = $env:SCANHUB_ARG | ConvertFrom-Json; "
                  "Start-Process cmd.exe -Verb RunAs -WorkingDirectory $a.dir -ArgumentList ('/k ' + $a.line)")
            line = subprocess.list2cmdline(cmd)
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                               env={**os.environ, "SCANHUB_ARG": json.dumps({"dir": install_dir, "line": line})}, timeout=600,
                               creationflags=NO_WINDOW)
            ok = r.returncode == 0
            job["lines"].append("Открыто в окне консоли администратора." if ok else "Запуск отменён (UAC).")
        else:
            subprocess.Popen(["cmd", "/k", *cmd], cwd=install_dir, creationflags=subprocess.CREATE_NEW_CONSOLE)
            ok = True
            job["lines"].append("Открыто в отдельном окне консоли.")
        job.update(status="done", finished=now(), code=0 if ok else -1,
                   verdict=["launched", "Открыто"] if ok else ["error", "Отменено"])
        finish_job(job)
        return job

    if mode.get("handler"):
        # вывод разбирает сам ScanHub (Sigcheck → корневые сертификаты)
        def work_handler():
            try:
                code, v = intel.handle(mode["handler"], exe, target, job["lines"].append, lambda: job.get("stop"), job.setdefault("details", []))
            except Exception as e:
                job["lines"].append(f"[ScanHub] ошибка: {e}")
                code, v = 3, ["error", "Ошибка"]
            job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
            finish_job(job)
        threading.Thread(target=work_handler, daemon=True).start()
        return job

    if mode.get("elevated_log") or mode.get("elevated"):
        # одно окно UAC, ждём конца и показываем результат здесь: либо отчёт, который программа пишет в файл (HiJackThis),
        # либо вывод консольного сканера (Emsisoft a2cmd: сначала обновление баз — "pre", потом проверка)
        def work_elev():
            t0 = time.time()
            job["lines"].append("Жду подтверждения администратора (окно UAC)…")
            try:
                pre = [build_cmd(m, {"args": a}, exe, target, install_dir) for a in mode.get("pre", [])]
                ops = [{"type": "run", "cmd": c, "cwd": os.path.dirname(exe), "timeout": 1800, "label": "обновление баз"} for c in pre]
                # raw_cmdline: аргументы передаются как написаны (a2cmd ждёт /f="путь с пробелами", а не "/f=путь с пробелами")
                main = (subprocess.list2cmdline(cmd[:1]) + " " + " ".join(cmd[1:])) if mode.get("raw_cmdline") else cmd
                ops.append({"type": "run", "cmd": main, "cwd": os.path.dirname(exe), "timeout": int(mode.get("timeout", 900)), "label": "проверка",
                            "console": bool(mode.get("console")), "answers": mode.get("answers")})   # своя скрытая консоль (MinerSearch без неё падает)
                rep_dir = os.path.join(DATA, "reports", job["id"])
                if mode.get("pause_sensors"):
                    metrics.SENSORS_PAUSE["until"] = time.time() + sum(o["timeout"] for o in ops) + 120
                    ops.insert(0, {"type": "run", "cmd": ["schtasks", "/End", "/TN", metrics.SENSORS_TASK], "timeout": 30, "quiet": True})
                if mode.get("elevated_log"):
                    ops.append({"type": "copy_glob", "src_dir": os.path.dirname(exe), "pattern": mode["elevated_log"], "dst_dir": rep_dir,
                                "newer_than": t0 - 5, "timeout": 60})
                try:
                    res = deepscan.run_elevated(ops, timeout=sum(o["timeout"] for o in ops) + 60,
                                                on_started=lambda: job["lines"].append("права выданы ✓ — " + mode.get("started_text", "идёт проверка, обычно 1–3 минуты…")),
                                                on_progress=lambda s: job.__setitem__("progress", s))
                except PermissionError:
                    job["lines"].append("Права администратора не выданы (UAC отменён).")
                    job.update(code=-1, verdict=["error", "Отменено"], status="done", finished=now())
                    finish_job(job)
                    return
                if mode.get("elevated"):
                    for o, r in zip(ops, res):
                        if o.get("quiet"):
                            continue
                        if o is not ops[-1]:
                            job["lines"].append(f"[{o['label']}: код {r.get('code')}]")
                        job["lines"] += [ANSI.sub("", l) for l in (r.get("out") or r.get("error") or "").splitlines() if l.strip()]
                    code = res[-1].get("code") if res and res[-1].get("ok") else -1
                    v = verdict(m, mode, code, job["lines"])
                    if m["id"] == "minersearch":    # 2.5: итог — по его отчёту (без окна MinerSearch), а не просто «Готово»
                        v = _minersearch_verdict(t0, job) or v
                    job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
                    finish_job(job)
                    return
                logs = sorted(glob.glob(os.path.join(rep_dir, mode["elevated_log"])), key=os.path.getmtime)
                if not logs:
                    out = (res[0].get("out") or res[0].get("error") or "") if res else ""
                    job["lines"].append("Отчёт не появился." + (f" Вывод: {out[-500:]}" if out else ""))
                    code, v = 3, ["error", "Нет отчёта"]
                else:
                    raw = open(logs[-1], "rb").read()
                    text = (raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else decode(raw)).lstrip("﻿")
                    job["lines"] += ["", f"Отчёт: {logs[-1]}", ""] + text.splitlines()
                    n = sum(1 for l in text.splitlines() if re.match(mode.get("item_regex", r"^[A-Z]\d+(-\w+)?\s+-\s"), l))
                    job["report"] = logs[-1]
                    code, v = 0, ["launched", f"Отчёт готов: записей {n} — разбирать вручную"]
            except Exception as e:
                job["lines"].append(f"[ScanHub] ошибка: {e}")
                code, v = 3, ["error", "Ошибка"]
                report.record(f"{m['id']}: {mode['id']}", e)
            job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
            finish_job(job)
        def work_elev_wrap():
            try:
                work_elev()
            finally:
                if mode.get("pause_sensors"):
                    metrics.SENSORS_PAUSE["until"] = 0      # датчики ScanHub сам запустит снова через несколько секунд
        threading.Thread(target=work_elev_wrap, daemon=True).start()
        return job

    if mode.get("gui"):
        # GUI-программы: просто запускаем (при необходимости — с правами администратора)
        if mode.get("admin") or m.get("admin"):
            ps = ("$a = $env:SCANHUB_ARG | ConvertFrom-Json; "
                  "$p = @{FilePath=$a.exe; WorkingDirectory=$a.dir; Verb='RunAs'}; "
                  "if ($a.args.Count) { $p.ArgumentList = $a.args }; Start-Process @p")
            arg = json.dumps({"exe": cmd[0], "dir": os.path.dirname(exe), "args": cmd[1:]})
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                               env={**os.environ, "SCANHUB_ARG": arg}, timeout=600, creationflags=NO_WINDOW)
            ok = r.returncode == 0
            job["lines"].append("Запущено с правами администратора." if ok else
                                "Запуск отменён или не удался: " + (r.stderr.strip() or r.stdout.strip()))
        else:
            subprocess.Popen(cmd, cwd=os.path.dirname(exe))
            ok = True
            job["lines"].append("Программа открыта в отдельном окне.")
        job.update(status="done", finished=now(), code=0 if ok else -1,
                   verdict=["launched", "Открыто"] if ok else ["error", "Не запущено"])
        finish_job(job)
        return job

    def run_once(c):
        p = subprocess.Popen(c, cwd=install_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, creationflags=NO_WINDOW,
                             env={**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"})
        job["pid"] = p.pid
        # «Стоп» срабатывает и когда программа ничего не пишет; вышедшая программа, чей вывод держит
        # дочерний процесс, тоже не подвешивает задачу
        done = [0]

        def on_raw(raw):
            line = ANSI.sub("", decode(raw).rstrip("\r\n"))
            if job.get("count") and tid == "clamav" and re.search(r": (?:OK|Empty file|Excluded|Symbolic link)$", line):
                done[0] += 1
                of = job["count"]["n"]
                if of and (done[0] % 5 == 0 or done[0] == of):
                    live.tell(done=min(done[0], of))
                    job["progress"] = f"файл {min(done[0], of)} из {of}"
                return
            m_ = re.search(r"[━╸─]\s+(\d+)/(\d+)\b", line) if tid == "atomscan" else None
            if m_:                                         # полоска хода Atomdrift: в журнале она не нужна, а число файлов показываем
                if job.get("count"):
                    job["count"]["n"] = int(m_[2])
                    live.tell(done=int(m_[1]))
                    job["progress"] = f"файл {m_[1]} из {m_[2]}"
                return
            job["lines"].append(line)
        if deepscan:
            deepscan.pump(p, on_raw, _watch_clam(p, job, c) if tid == "clamav" and mode.get("multi") else lambda: job.get("stop"))
        else:                                  # без psutil модуль не загрузился — по-старому
            for raw in p.stdout:
                on_raw(raw)
        try:
            return p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            return -1

    def work():
        live.use(job["live"])
        try:
            if tid == "die":
                code, v = dieinfo.scan(exe, target, job["lines"].append, lambda: job.get("stop"), job.setdefault("details", []), more, most=300 if full else None)
                job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
                return finish_job(job)
            if tid == "atomscan" and mode_id != "version":
                live.stage("rules")
                try:
                    atomtraits.update(job["lines"].append, exe)
                except Exception as e:
                    job["lines"].append(f"[ScanHub] правила Atomdrift не обновились ({e}) — проверяю с уже скачанными")
            start = len(job["lines"])
            live.stage("base" if tid == "clamav" and mode.get("multi") else "look")
            code = run_once(cmd)
            if tid == "atomscan":
                atomtraits.purge_testdata()
            v = verdict(m, mode, code, job["lines"])
            for f in more if tid == "defender" else []:    # Defender берёт по одному файлу за раз
                if job.get("stop") or v[0] != "clean":
                    break
                at = len(job["lines"])
                code = run_once(build_cmd(m, mode, exe, f, install_dir))
                v = verdict(m, mode, code, job["lines"][at:])
            if tid == "atomscan" and code != 0 and atomtraits.crashed(job["lines"][start:]):
                job["lines"].append(atomtraits.CRASH_NOTE)
                v = ["error", "Сканер не сработал"]
            if tid == "trufflehog":
                v = secrets_report(job["lines"], start)
            if tid == "clamav" and code == 1 and deepscan:
                found = {}
                for l in job["lines"]:
                    if l.strip().endswith(" FOUND") and ": " in l:
                        path, name = l.strip()[:-6].rsplit(": ", 1)
                        found[path] = name
                found, locked, cut = gaps.split_clam(found)
                g = gaps.note(locked, cut)
                if g:
                    live.tell(gaps=g)
                    gaps.tell(g, job["lines"].append)
                    if not found:
                        code, v = 0, gaps.verdict(g, os.path.isfile(target))
                if found:
                    job["lines"].append("\n[ScanHub] перепроверяю находки: цифровые подписи и VirusTotal…")
                    vv, real, fp, sus = deepscan.verify(found, "ClamAV", config(), lambda: job.get("stop"))
                    job["lines"] += ["  ✗ " + x for x in real] + ["  ✓ " + x for x in fp]
                    job["found"] = [{"path": x, "name": found[x], "engine": "ClamAV", "real": True} for x in sus if os.path.isfile(x)]
                    if not real:
                        v = ["clean", f"Ложные тревоги ClamAV: {len(fp)}"]
            job.update(code=code, verdict=v,
                       status="stopped" if job.get("stop") else "done")
        except Exception as e:
            job["lines"].append(f"[ScanHub] ошибка запуска: {e}")
            job.update(code=-1, verdict=["error", "Ошибка запуска"], status="done")
        job["finished"] = now()
        finish_job(job)
    threading.Thread(target=work, daemon=True).start()
    return job


SMART_EXT = {".exe": 0, ".msi": 0, ".scr": 0, ".com": 0, ".pif": 0, ".bat": 1, ".cmd": 1, ".ps1": 1, ".vbs": 1, ".vbe": 1,
             ".js": 1, ".jse": 1, ".wsf": 1, ".hta": 1, ".jar": 1, ".lnk": 1, ".py": 2, ".dll": 2, ".node": 2, ".sys": 2, ".cpl": 2, ".ocx": 2,
             ".zip": 3, ".rar": 3, ".7z": 3, ".iso": 3, ".msix": 3, ".appx": 3, ".apk": 3, ".docm": 3, ".xlsm": 3, ".pptm": 3,
             ".doc": 4, ".xls": 4, ".pdf": 4,
             ".mjs": 1, ".cjs": 1, ".psm1": 1, ".sct": 1, ".chm": 1, ".xll": 1, ".url": 1, ".scf": 1, ".reg": 1, ".msp": 0, ".gadget": 1,
             ".img": 3, ".vhd": 3, ".vhdx": 3, ".cab": 3, ".gz": 3, ".tgz": 3, ".tar": 3, ".xz": 3, ".bz2": 3, ".ace": 3, ".arj": 3, ".z": 3,
             ".xlsb": 3, ".xlam": 3, ".xltm": 3, ".dotm": 3, ".ppam": 3, ".ppsm": 3, ".one": 3, ".rtf": 4}


def smart_files(target, limit=3000, max_mb=100):
    """Быстрая проверка папки: только то, что может быть опасным (программы, библиотеки, скрипты, архивы, документы с макросами),
    до max_mb МБ; сначала исполняемые. Возвращает (файлы, всего подходящих, всего файлов)."""
    found, total = [], 0
    for root, dirs, names in os.walk(target, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d.lower() not in ("$recycle.bin", "system volume information")]
        low = root[len(target):].lower().split(os.sep)
        for n in names:
            total += 1
            pr = SMART_EXT.get(os.path.splitext(n)[1].lower())
            if ".git" in low or pr is not None and "node_modules" in low and n.lower().endswith((".js", ".mjs", ".cjs", ".py", ".cmd", ".ps1")):
                continue                                   # тысячи мелких файлов чужих библиотек: их берёт полная проверка, а программы оттуда — и быстрая
            f = os.path.join(root, n)
            if pr is None:
                if not gaps.program_inside(f):             # программу могли назвать .txt или .jpg
                    continue
                pr = 0 if os.path.splitext(n)[1].lower() in gaps.PLAIN_EXT else 2
            try:
                # программы и скрипты — любого размера: вредонос иногда специально «раздувают», чтобы антивирусы его пропустили
                if pr <= 1 or os.path.getsize(f) <= max_mb * 2 ** 20:
                    found.append((pr, f))
            except OSError:
                pass
    found.sort()
    return [f for _, f in found[:limit]], len(found), total


def _mask(secret):
    s = str(secret or "").strip()
    return (s[:4] + "…" + s[-2:]) if len(s) > 10 else "…" if s else "?"


def secrets_report(lines, start):
    """TruffleHog выдаёт находки в JSON вместе с самим секретом. В журнал ScanHub секреты не попадают: оставляем
    тип ключа, файл, строку и маску (первые 4 и последние 2 символа)."""
    found, summary, other = [], None, []
    for l in lines[start:]:
        if not l.startswith("{"):
            other.append(l)
            continue
        try:
            d = json.loads(l)
        except ValueError:
            continue
        if "DetectorName" in d:
            fs = ((d.get("SourceMetadata") or {}).get("Data") or {})
            loc = fs.get("Filesystem") or fs.get("Git") or {}
            found.append({"type": d.get("DetectorName"), "file": loc.get("file") or "?", "line": loc.get("line"),
                          "commit": (loc.get("commit") or "")[:8], "verified": bool(d.get("Verified")), "mask": _mask(d.get("Raw"))})
        elif d.get("msg") == "finished scanning":
            summary = d
        elif str(d.get("level", "")).startswith("error"):
            other.append("ошибка: " + str(d.get("msg") or "") + (f" ({d.get('error')})" if d.get("error") else ""))
    out = [x for x in other if x.strip()][:30]
    by_file = {}
    for f in found:
        by_file.setdefault(f["file"], []).append(f)
    for file, items in sorted(by_file.items()):
        out.append(f"{file}")
        for f in items:
            out.append(f"  {'✕ ДЕЙСТВУЕТ' if f['verified'] else '!'} {f['type']}" + (f", строка {f['line']}" if f["line"] else "")
                       + (f", коммит {f['commit']}" if f["commit"] else "") + f" · {f['mask']}")
    if summary:
        mb = int(summary.get("bytes", 0)) / 2 ** 20
        out.append(f"\nПросмотрено: {mb:.1f} МБ (фрагментов: {summary.get('chunks', 0)}).")
    ver = sum(f["verified"] for f in found)
    in_env = [f for f in found if os.path.basename(str(f["file"])).lower().startswith(".env") and not f["commit"]]
    if found:
        if in_env:
            out.append(f"\nВ файлах .env: {len(in_env)}. Ключам там и место, если .env указан в .gitignore и никогда не попадал на GitHub "
                       "или к другим людям — тогда ничего делать не нужно.")
        if len(in_env) < len(found):
            out.append("\nКлюч прямо в коде или в истории git — удали его оттуда и перевыпусти в кабинете сервиса: старый считай утёкшим, "
                       "если код уходил на GitHub или к другим людям. Храни ключи в .env, а .env — в .gitignore.")
    lines[start:] = out
    if ver:
        return ["threat", f"Действующие ключи: {ver}"]
    if found and len(in_env) == len(found):
        return ["unknown", f"Ключи в .env: {len(found)} — проверь, что .env в .gitignore"]
    if found:
        return ["suspicious", f"Ключи и пароли в коде: {len(found) - len(in_env)}"]
    return ["clean", "Ключей и паролей не найдено"]


_LINK_HOSTS = {}


UPDATE_KEEP = {"data", "apps", "python", "_backup", "dev", ".git"}     # это при обновлении не трогаем


UPD_PROG = {}          # ход обновления ScanHub для окна: stage, pct, text, error


def _upd(stage, pct, text):
    UPD_PROG.update(stage=stage, pct=round(pct, 1), text=text, error=None)


def fresh_python(code, folder):
    """Нужен ли новой версии ScanHub Python посвежее. Если да — скачать с python.org, сверить и разложить рядом с новыми файлами.
    → список файлов для замены. Не вышло — остаётся прежний Python: ScanHub с ним работает."""
    import hashlib
    import io
    import zipfile
    here = os.path.join(ROOT, "python")
    if os.path.normcase(os.path.dirname(os.path.abspath(sys.executable))) != os.path.normcase(here):
        return []                                      # Python поставил сам человек: не наше дело
    m = re.search(r'^PY_EMBED = \("(3\.\d+\.\d+)", "([0-9a-f]{64})"\)', code, re.M)
    want = tuple(map(int, m.group(1).split("."))) if m else ()
    if not m or want[:2] != sys.version_info[:2] or want <= sys.version_info[:3]:      # другой 3.x не подойдёт к установленным пакетам
        return []
    try:
        _upd("python", 84, f"скачиваю Python {m.group(1)}")
        req = urllib.request.Request(f"https://www.python.org/ftp/python/{m.group(1)}/python-{m.group(1)}-embed-amd64.zip", headers={"User-Agent": "ScanHub"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read(60 << 20)
        if hashlib.sha256(data).hexdigest() != m.group(2):
            raise ValueError("контрольная сумма не совпала")
        out = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if not re.fullmatch(r"[\w.\-]+", n) or n.endswith("._pth"):      # пути к папкам ScanHub записаны в нашем ._pth
                    continue
                os.makedirs(os.path.join(folder, "python"), exist_ok=True)
                with open(os.path.join(folder, "python", n), "wb") as f:
                    f.write(z.read(n))
                out.append(os.path.join("python", n))
        return out
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        print("Python не обновлён:", e)
        shutil.rmtree(os.path.join(folder, "python"), ignore_errors=True)
        return []


def tidy(days=30):
    """Убрать за собой: журналы проверок, которых уже нет в истории, и остатки оборвавшихся запусков. Чужие имена не трогаем."""
    try:
        keep = set()
        for p in [HISTORY_FILE, ULTRA_FILE] + glob.glob(os.path.join(DATA, "ultra_history", "*")):
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as f:
                    keep.update(re.findall(r"\b[0-9a-f]{10}\b", f.read()))
        now, n = time.time(), 0
        for e in list(os.scandir(LOGS)) + list(os.scandir(DATA)):
            m, old = re.fullmatch(r"([0-9a-f]{10})\.(?:log|json)", e.name), now - e.stat(follow_symlinks=False).st_mtime
            if e.is_file(follow_symlinks=False) and (m and m[1] not in keep and old > days * 86400
                                                     or re.fullmatch(r"elev_[0-9a-f]{32}\.(?:out\.json|started|progress)|fps_live\.csv", e.name) and old > 86400):
                os.remove(e.path)
                n += 1
        return n
    except OSError:
        return 0


def self_update_start():
    """Обновление в фоне — окно спрашивает ход через /api/self_update/progress и рисует проценты."""
    if UPD_PROG.get("stage") not in (None, "error", "done"):
        return dict(UPD_PROG)
    _upd("check", 1, "проверяю, какая версия последняя")

    def work():
        try:
            self_update_apply()
        except Exception as e:
            UPD_PROG.update(stage="error", error=str(e))
    threading.Thread(target=work, daemon=True).start()
    return dict(UPD_PROG)


def self_update_apply():
    """Обновление в одну кнопку: скачать архив выпуска с GitHub, сверить SHA-256, поставить поверх и перезапуститься."""
    import hashlib
    import zipfile
    _upd("check", 2, "проверяю, какая версия последняя")
    info = self_update(force=True)
    if not info.get("newer"):
        raise RuntimeError("новой версии нет — у тебя последняя")
    a, repo = info.get("asset") or {}, info["repo"]
    url = a.get("url") or ""
    if not url.startswith(f"https://github.com/{repo}/releases/download/"):
        raise RuntimeError("в выпуске нет архива ScanHub — скачай его со страницы выпуска")
    if (a.get("size") or 0) > 300 * 2 ** 20:
        raise RuntimeError("архив выпуска слишком большой")
    up = os.path.join(DATA, "update")
    quiet.recover_update(ROOT)
    if os.path.exists(os.path.join(up, "swap.json")):       # прежние файлы ещё не вернулись — их копию стирать нельзя
        raise RuntimeError("прошлое обновление ещё не убрано до конца — перезапусти компьютер и попробуй снова")
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    zpath = os.path.join(up, "update.zip")
    req = urllib.request.Request(url, headers={"User-Agent": f"ScanHub/{VERSION}"})
    h = hashlib.sha256()
    total, got = a.get("size") or 0, 0
    _upd("download", 3, f"скачиваю ScanHub {info.get('latest')}")
    with urllib.request.urlopen(req, timeout=120) as r, open(zpath, "wb") as f:
        total = total or int(r.headers.get("Content-Length") or 0)
        while chunk := r.read(1 << 16):
            h.update(chunk)
            f.write(chunk)
            got += len(chunk)
            if total:
                _upd("download", 3 + 77 * got / total, f"скачиваю: {got / 2 ** 20:.1f} из {total / 2 ** 20:.1f} МБ")
    _upd("verify", 81, "сверяю контрольную сумму с GitHub")
    want = (a.get("digest") or "").lower()
    if not want.startswith("sha256:"):
        raise RuntimeError("GitHub не дал контрольную сумму архива — без сверки не ставлю. Скачай новую версию со страницы выпуска")
    if want[7:] != h.hexdigest():
        raise RuntimeError("архив не совпал с контрольной суммой GitHub — не ставлю")
    with zipfile.ZipFile(zpath) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        _upd("install", 84, "ставлю новые файлы")
        top = {n.split("/", 1)[0] for n in names}
        strip = top.pop() + "/" if len(top) == 1 and all("/" in n for n in names) else ""
        if not any(n == strip + "scanhub.py" for n in names):
            raise RuntimeError("в архиве нет ScanHub — не ставлю")
        # 2.6: сначала распаковываем и проверяем всё в стороне, потом меняем файлы с возможностью вернуть прежние
        files, new = [], os.path.join(up, "new")
        for n in names:
            rel = n[len(strip):]
            parts = rel.replace("\\", "/").split("/")
            if not rel or ".." in parts or parts[0] in UPDATE_KEEP or ":" in rel:
                continue
            dst = os.path.join(new, *parts)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            data = z.read(n)                            # zip сверяет CRC каждого файла: битый архив — ошибка здесь, до замены
            if parts[-1].endswith(".py"):
                try:
                    compile(data, rel, "exec")
                except (SyntaxError, ValueError):
                    raise RuntimeError(f"в новой версии повреждён файл {rel} — не ставлю")
            with open(dst, "wb") as f:
                f.write(data)
            files.append(os.path.join(*parts))
        files += fresh_python(z.read(strip + "scanhub.py").decode("utf-8"), new)
    quiet.swap_files(ROOT, up, files, lambda i: i % 10 or _upd("install", 86 + 12 * i / max(1, len(files)), f"ставлю новые файлы: {i} из {len(files)}"))
    copied = len(files)
    shutil.rmtree(up, ignore_errors=True)
    _upd("restart", 100, "перезапускаю ScanHub")
    # новая копия сервера ждёт, пока освободится порт, и поднимается сама; окно увидит новую версию и перезагрузится
    py = sys.executable.replace("python.exe", "pythonw.exe")
    subprocess.Popen([py, os.path.join(ROOT, "scanhub.py"), "--no-open", "--after-update"], cwd=ROOT,
                     close_fds=True, creationflags=NO_WINDOW | 0x00000200)
    threading.Timer(1.5, os._exit, [0]).start()
    return {"ok": True, "version": info.get("latest"), "files": copied}


def self_update(force=False):
    """Вышла ли новая версия ScanHub: последний выпуск в GitHub Releases. Раз в 6 часов, только номер версии и ссылка."""
    repo = (config().get("update_repo") or UPDATE_REPO).strip()
    if not re.fullmatch(r"[\w.\-]+/[\w.\-]+", repo):
        return {"enabled": False, "current": VERSION}
    st = state()
    c = st.get("self_update") or {}
    age = time.time() - c.get("checked", 0)
    # после неудачи (нет сети, обрыв SSL) — снова через 10 минут, а не через 6 часов
    if force or c.get("repo") != repo or not c.get("checked") or age > 6 * 3600 or (c.get("error") and age > 600):
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                         headers={"User-Agent": f"ScanHub/{VERSION}", "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                d = json.load(r)
            assets = [{"name": a.get("name"), "url": a.get("browser_download_url"), "size": a.get("size"), "digest": a.get("digest")}
                      for a in d.get("assets") or []]
            # для обновления берём архив с кодом (ScanHub-1.2.3.zip); полный с Python — только если другого нет
            asset = next((a for a in assets if re.fullmatch(r"ScanHub-[\d.]+\.zip", a["name"] or "")), None) or \
                next((a for a in assets if a["name"] == "ScanHub-Windows.zip"), None)
            c = {"repo": repo, "checked": time.time(), "latest": str(d.get("tag_name") or "").lstrip("vV"), "url": d.get("html_url"),
                 "notes": str(d.get("body") or "")[:1500], "published": d.get("published_at"), "asset": asset}
        except Exception as e:
            c = {**c, "repo": repo, "checked": time.time(), "error": str(e)[:200]}
        with lock:
            st = state()
            st["self_update"] = c
            save_json(STATE_FILE, st)
    ver = lambda v: [int(x) for x in re.findall(r"\d+", v or "0")[:4]]      # до 4 чисел: 2.0.9.5 новее 2.0.9
    return {"enabled": True, "current": VERSION, "repo": repo, **c,
            "newer": bool(c.get("latest")) and ver(c.get("latest")) > ver(VERSION)}


def link_hosts():
    """Сайты, которые окно может открыть в браузере: все, что упомянуты в реестре сканеров и в файлах окна.
    Чужая программа, узнавшая токен, не сможет открыть через ScanHub произвольный (фишинговый) адрес."""
    files = glob.glob(os.path.join(REGISTRY, "*.json")) + glob.glob(os.path.join(ROOT, "ui", "*.js")) + [UI_FILE] +         glob.glob(os.path.join(ROOT, "*.py"))
    stamp = tuple(sorted((f, os.path.getmtime(f)) for f in files if os.path.exists(f)))
    if _LINK_HOSTS.get("stamp") != stamp:
        hosts = {"github.com", "www.virustotal.com", "www.filescan.io", "metadefender.com", "hybrid-analysis.com", "osv.dev",
                 "hashlookup.circl.lu", "www.loldrivers.io"}
        for f in files:
            try:
                hosts |= {h.lower() for h in re.findall(r"https://([A-Za-z0-9.\-]+)", open(f, encoding="utf-8", errors="replace").read())}
            except OSError:
                pass
        _LINK_HOSTS.update(stamp=stamp, hosts=hosts)
    return _LINK_HOSTS["hosts"]


FULL_ONLINE = {"virustotal": 40, "filescan": 60, "metadefender": 60, "circl": 60}      # больше бесплатные ключи не дают за разумное время


def finish_job(job):
    job["progress"] = None
    if job["live"].get("gaps"):
        job["gaps"] = job["live"]["gaps"]
    if job.get("count"):
        n = job["live"].get("count")
        if isinstance(n, int):
            job["count"]["n"] = n
        if job.get("stop") or (job.get("verdict") or [""])[0] == "error":
            job["count"]["n"] = job["live"].get("done")
    if job.get("batch"):
        threading.Thread(target=taken_away, daemon=True).start()
    if job.get("listfile"):
        try:
            os.remove(job["listfile"])
        except OSError:
            pass
    with open(job["log"], "w", encoding="utf-8") as f:
        f.write(f"# {job['tool_name']} — {job['mode_label']}\n# {' '.join(job['cmd'])}\n\n")
        f.write("\n".join(job["lines"]))
    with lock:
        h = load_json(HISTORY_FILE, [])
        h.insert(0, {**{k: job[k] for k in ("id", "tool", "tool_name", "mode_label", "target", "started",
                                            "finished", "code", "verdict", "batch", "log")},
                     **({"sec": round(time.time() - job["t0"], 1), "size": job["size"],          # по ним считаем «сколько осталось» в следующий раз
                         "sent": "send" in job["live"].get("been", ())} if job.get("expect") and job["status"] == "done" else {})})
        save_json(HISTORY_FILE, h[:300])
    if job.get("batch"):                                   # подробности проверки файла: чтобы открыть её и после перезапуска
        try:
            with open(job["log"][:-4] + ".json", "w", encoding="utf-8") as f:
                json.dump({k: v for k, v in job.items() if k not in ("lines", "portrait", "listfile", "live", "expect")}, f, ensure_ascii=False, default=str)
        except (OSError, TypeError, ValueError):
            pass


RENAMED = {"polygon": ("Полигон ScanHub", "ScanHub Mirage"), "sandbox": ("Песочница Windows", "ScanHub Sandbox")}


def renamed(rows):
    """Старые записи истории показываем под новыми именами наших проверок (2.6.1), сам файл не переписываем."""
    for r in rows:
        old = RENAMED.get(r.get("tool")) if isinstance(r, dict) else None
        if old and r.get("tool_name") == old[0]:
            r["tool_name"] = old[1]
    return rows


def recall(ids):
    """Проверки файлов, которых нет в памяти (ScanHub перезапускали), поднять с диска. Подробностей могло не сохраниться:
    тогда остаются итог из истории и журнал сканера."""
    lost = [str(i) for i in ids if str(i) not in jobs and re.fullmatch(r"[0-9a-f]{10}", str(i))]
    if not lost:
        return
    past = {h.get("id"): h for h in renamed(load_json(HISTORY_FILE, [])) if h.get("batch")}
    for i in lost:
        if i not in past:
            continue
        kept, lines = load_json(os.path.join(LOGS, f"{i}.json"), {}), []
        try:
            with open(os.path.join(LOGS, f"{i}.log"), encoding="utf-8", errors="replace") as f:
                lines = f.read().split("\n")
        except OSError:
            pass
        jobs.setdefault(i, {"mode": "", "details": [], "size": None, "gui": False, "progress": None, "cmd": [lines[1][2:]] if len(lines) > 1 else [],
                            **past[i], **(kept if isinstance(kept, dict) else {}), "id": i, "status": "done", "lines": lines[3:], "live": {}, "expect": None, "listfile": None})


def stop_job(jid):
    if jid in UPDATERS:
        UPDATERS[jid].stop()
    job = jobs.get(jid)
    if job and job["status"] == "running":
        job["stop"] = True
    if job and job.get("pid") and job["status"] == "running":
        quiet.run(["taskkill", "/PID", str(job["pid"]), "/T", "/F"], 30)


# ---------------------------------------------------------------- системная информация

_sys_cache = {}


def system_info(m):
    if not m["source"].get("status_ps"):
        return None
    hit = _sys_cache.get(m["id"])
    if hit and time.time() - hit[0] < 120:
        return hit[1]
    try:
        out = quiet.run(["powershell", "-NoProfile", "-Command", quiet.UTF8 + m["source"]["status_ps"]], timeout=120).stdout
        info = json.loads(out.decode("utf-8", "replace"))
    except Exception:
        info = None
    _sys_cache[m["id"]] = (time.time(), info)
    return info


def _tool_item(m, st):
    """Карточка одного инструмента для окна."""
    ts = st["tools"].get(m["id"], {})
    exe = exe_path(m, ts)
    item = {**m, "state": ts, "ready": bool(exe), "exe_path": exe, "busy": busy.get(m["id"]),
            "auto_update": auto_on(m, ts), "section": m.get("section", "scanners")}
    if m["source"]["type"] == "system":
        item["system"] = system_info(m)
    sv = item.get("state") or ts
    item["update_available"] = bool(exe and sv.get("installed") and ts.get("latest")
                                    and sv["installed"] != ts["latest"])
    # антивирусы со встроенными базами (KVRT, CureIt) устаревают за пару дней
    if exe and ts.get("installed_at") and m.get("max_age_days"):
        age = (datetime.now() - datetime.fromisoformat(ts["installed_at"])).days
        item["age_days"] = age
        item["stale"] = age >= m["max_age_days"]
    nd = m.get("needs_data")
    if m["source"]["type"] == "builtin" and m["source"].get("builtin") in intel.BUILTINS:
        iv = intel.view(m["source"]["builtin"])
        if iv:
            item["state"] = {**ts, **iv}
            item["age_days"] = (datetime.now() - datetime.fromisoformat(iv["installed_at"])).days
    if exe and nd and nd.get("builtin") == "yara":
        item["data_missing"] = not yarascan.installed()
        ym = yarascan.meta()
        if ym:
            item["state"] = {**ts, "installed": ym["version"], "installed_at": ym["updated"], "rules": ym["rules"],
                             "verified": "SHA-256 сверена с GitHub"}
            age = (datetime.now() - datetime.fromisoformat(ym["updated"])).days
            item["age_days"] = age
            item["stale"] = age >= m.get("max_age_days", 14)
        try:
            import yara_x  # noqa: F401
        except ImportError:
            item["missing"] = [{"label": "модуль yara-x (pip install yara-x)", "url": "https://pypi.org/project/yara-x/", "path": ""}]
            item["ready"] = False
    elif exe and nd and nd.get("builtin") == "polygon":
        why = polygon.why_not()
        item["data_missing"] = not why and not polygon.installed()
        if polygon.installed():
            item["state"] = {**ts, "installed": polygon.SOGEN, "verified": "SHA-256 сверена с закреплённой"}
        if why:
            item["missing"] = [{"label": "64-битный процессор Intel или AMD и Python 3.14", "url": "https://github.com/momo5502/sogen", "path": ""}]
            item["ready"] = False
    elif exe and m["source"].get("builtin") == "sandbox":
        why = sandbox.why_not()
        if why:
            item["missing"] = [{"label": why, "url": m["homepage"], "path": ""}]
            item["ready"] = False
    elif exe and nd and not glob.glob(os.path.join(ts.get("path") or "", nd["glob"])):
        item["data_missing"] = True
    missing = [r for r in m.get("requires", []) if not os.path.exists(os.path.expandvars(r["path"]))]
    if item.get("missing") and not missing:
        missing = item["missing"]
    if missing:
        item["missing"] = missing
        item["ready"] = False
    return item


def tools_view():
    st = state()
    out = []
    for m in registry():
        try:
            out.append(_tool_item(m, st))
        except Exception as e:            # одна сломанная карточка не должна оставлять окно без всех инструментов
            out.append({**m, "state": {"error": f"карточка не загрузилась: {e}"}, "ready": False, "exe_path": None, "busy": None,
                        "auto_update": False, "section": m.get("section", "scanners")})
    return out


assistant.HOOKS["tools"] = tools_view      # агент видит список сканеров, не импортируя сервер
assistant.HOOKS["act"] = lambda action, arg: agent_action(action, arg)   # «Сделай сам»: действия из одобренного плана
assistant.HOOKS["url"] = lambda: f"http://{HOST}:{PORT}"                  # адрес для инструментов агента (mcp_server.py)
assistant.HOOKS["check"] = lambda kind: agent_check(kind)                 # 2.2: проверки, которые агент запускает сам


def pick(kind):
    """Нативный диалог выбора файла/папки (в отдельном процессе, чтобы Tk не мешал серверу)."""
    code = ("import tkinter as tk, tkinter.filedialog as fd, sys\n"
            "r=tk.Tk(); r.withdraw(); r.attributes('-topmost', True)\n"
            f"p = fd.askdirectory(title='Папка для проверки') if {kind == 'folder'!r} "
            "else fd.askopenfilename(title='Файл для проверки')\n"
            "sys.stdout.write(p or '')")
    py = sys.executable.replace("pythonw.exe", "python.exe")
    out = quiet.run([py, "-I", "-c", code], timeout=3600, text=True, encoding="utf-8").stdout.strip()
    if out:
        PICKED.add(os.path.normpath(out))
    return os.path.normpath(out) if out else ""


PICKED = set()       # что человек сам выбрал в окне выбора файла/папки — только это можно уничтожить шредером

# ---------------------------------------------------------------- перетаскивание файлов в окно
# Браузер не сообщает странице путь перетащенного файла — только имя, размер и дату. Поэтому сначала ищем файл там,
# откуда его обычно тащат: выделенное в открытых окнах Проводника, их папки, Рабочий стол и Загрузки. Нашли — проверяем
# сам файл (тогда работает и карантин). Не нашли (тащили из браузера, архива…) — окно присылает содержимое, проверяем копию.
DROP = os.path.join(DATA, "drop")
DROP_MAX = 2 * 2 ** 30
_LOCATE_PS = r"""$ErrorActionPreference = 'SilentlyContinue'
$sh = New-Object -ComObject Shell.Application
$sel = @(); $dirs = @()
foreach ($w in @($sh.Windows())) { try { $d = $w.Document; foreach ($i in @($d.SelectedItems())) { $sel += $i.Path }; $dirs += $d.Folder.Self.Path } catch {} }
$dirs += [Environment]::GetFolderPath('Desktop'); $dirs += [Environment]::GetFolderPath('CommonDesktopDirectory')
$dirs += $sh.NameSpace('shell:Downloads').Self.Path
(@{sel = @($sel); dirs = @($dirs)} | ConvertTo-Json -Compress)"""


def drop_locate(files):
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", _LOCATE_PS], capture_output=True, timeout=20,
                           creationflags=NO_WINDOW)
        found = json.loads(r.stdout.decode("utf-8", "replace").strip() or "{}")
    except Exception:
        found = {}
    sel = [p for p in found.get("sel") or [] if p]
    dirs = [d for d in found.get("dirs") or [] if d] + intel.download_folders()
    out = []
    for f in files:
        name, size, is_dir = str(f.get("name") or ""), int(f.get("size") or 0), bool(f.get("dir"))
        mtime = (f.get("mtime") or 0) / 1000
        if not name or name != os.path.basename(name):
            out.append(None)
            continue
        cands = [p for p in sel if os.path.basename(p).lower() == name.lower()] + [os.path.join(d, name) for d in dirs]
        best = None
        for p in dict.fromkeys(os.path.normpath(c) for c in cands):
            if is_dir:
                if os.path.isdir(p):
                    best = p
                    break
                continue
            try:
                st = os.stat(p)
            except OSError:
                continue
            if os.path.isfile(p) and st.st_size == size:
                if not mtime or abs(st.st_mtime - mtime) < 3:
                    best = p
                    break
                best = best or p          # размер совпал, а дата нет — запасной вариант
        if best:
            PICKED.add(best)
        out.append(best)
    return out


def _drop_dir(did):
    if not re.fullmatch(r"[a-z0-9]{6,16}", did or ""):
        raise RuntimeError("неверный id")
    now_ = time.time()
    if os.path.isdir(DROP):
        for x in os.listdir(DROP):                       # копии старше суток больше не нужны
            p = os.path.join(DROP, x)
            try:
                if now_ - os.path.getmtime(p) > 86400:
                    shutil.rmtree(p, ignore_errors=True)
            except OSError:
                pass
    d = os.path.join(DROP, did)
    os.makedirs(d, exist_ok=True)
    return d


def _safe_name(name):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", os.path.basename(name or "")).strip(" .")
    return name[:180] or "file"


def drop_upload(did, name, size, rfile):
    if size > DROP_MAX:
        raise RuntimeError("файл больше 2 ГБ — выбери его кнопкой «Проверить файл»")
    path = os.path.join(_drop_dir(did), _safe_name(name))
    left = size
    with open(path, "wb") as f:
        while left > 0:
            chunk = rfile.read(min(left, 2 ** 20))
            if not chunk:
                break
            f.write(chunk)
            left -= len(chunk)
    time.sleep(0.5)
    if not os.path.isfile(path):
        raise RuntimeError("Microsoft Defender удалил файл сразу при сохранении — он считает его вирусом. Не запускай оригинал")
    return path


def drop_collect(did, paths):
    d, total = _drop_dir(did), 0
    for p in paths:
        p = os.path.normpath(p)
        if p not in PICKED or not os.path.isfile(p):        # копируем только то, что сами нашли для этого перетаскивания
            continue
        total += os.path.getsize(p)
        if total > DROP_MAX:
            raise RuntimeError("файлов больше чем на 2 ГБ — проверь их папку кнопкой «Проверить папку»")
        shutil.copy2(p, os.path.join(d, _safe_name(os.path.basename(p))))
    return d


# ---------------------------------------------------------------- фоновые задачи (системные проверки)

TASKS = {}
_last_notify = 0


def _hosts_set(enable):
    new = system.hosts_prepare(enable)
    deepscan.run_elevated([{"type": "copy", "src": new, "dst": system.HOSTS, "sha256": sha256(new)},
                           {"type": "run", "cmd": ["ipconfig", "/flushdns"], "timeout": 60}])
    os.remove(new)
    return system.hosts_status()


def _agent_data_ops():
    """Папка данных агентов (3.8, 2.5.1): Program Files\\ScanHub\\data — владелец «Администраторы», обычный пользователь
    только читает. Писать ему можно лишь в файл «want» (время «окно ScanHub открыто»): без права удалить, заменить
    ссылкой или поменять права. Старая общая папка ProgramData\\ScanHub больше не нужна — удаляется (ссылки внутри
    rmtree удаляет как ссылки, не заходя в них)."""
    d = metrics.AGENT_DATA
    q = lambda s: "'" + s.replace("'", "''") + "'"
    ps = (f"$d = {q(d)}; $w = Join-Path $d 'want'; "
          "if (-not (Test-Path -LiteralPath $w)) { New-Item -ItemType File -Path $w -Force | Out-Null }; "
          "icacls $d /setowner '*S-1-5-32-544' | Out-Null; icacls $w /setowner '*S-1-5-32-544' | Out-Null; "
          "icacls $w /grant '*S-1-5-32-545:(W)' | Out-Null; if ($LASTEXITCODE) { exit $LASTEXITCODE }")
    ops = [{"type": "mkdir", "path": d},
           {"type": "run", "cmd": ["powershell", "-NoProfile", "-Command", ps], "timeout": 60}]
    # второй агент, если он уже стоит, обновляем заодно — иначе старая версия продолжила бы писать в общую папку
    if metrics.sensors_installed():
        ops += [{"type": "run", "cmd": ["powershell", "-NoProfile", "-Command", _SENSORS_KILL], "timeout": 30},
                {"type": "copy", "src": os.path.join(ROOT, "agent", "sensors.ps1"), "dst": metrics.SENSORS_SCRIPT}]
    if system.memclean_installed():
        ops.append({"type": "copy", "src": os.path.join(ROOT, "agent", "memclean.ps1"), "dst": system.MEMCLEAN_SCRIPT})
    return ops + [{"type": "rmtree", "path": metrics.LEGACY_DATA}]


# завершить уже запущенного агента датчиков (иначе продолжит работать старая версия скрипта)
_SENSORS_KILL = ("Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like "
                 "'*ScanHub\\sensors.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")


def _sensors_set(enable):
    pf_dir = os.path.dirname(metrics.SENSORS_SCRIPT)
    if enable:
        tr = ('conhost.exe --headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File '
              f'"{metrics.SENSORS_SCRIPT}"')
        ops = [{"type": "run", "cmd": ["powershell", "-NoProfile", "-Command", _SENSORS_KILL], "timeout": 30},
               {"type": "mkdir", "path": pf_dir},
               {"type": "copy", "src": os.path.join(ROOT, "agent", "sensors.ps1"), "dst": metrics.SENSORS_SCRIPT},
               *_agent_data_ops(),
               {"type": "run", "cmd": ["schtasks", "/End", "/TN", metrics.SENSORS_TASK], "timeout": 30},
               {"type": "run", "cmd": ["schtasks", "/Create", "/TN", metrics.SENSORS_TASK, "/TR", tr, "/SC", "ONCE",
                                       "/ST", "00:00", "/RL", "HIGHEST", "/F"], "timeout": 60},
               # по умолчанию Windows не запускает задачи от батареи — для ноутбука это не годится
               {"type": "run", "cmd": ["powershell", "-NoProfile", "-Command",
                                       "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                                       "-ExecutionTimeLimit (New-TimeSpan -Hours 12) -MultipleInstances IgnoreNew; "
                                       "Set-ScheduledTask -TaskPath '\\ScanHub\\' -TaskName 'Sensors' -Settings $s | Out-Null"],
                "timeout": 60}]
    else:
        ops = [{"type": "run", "cmd": ["schtasks", "/End", "/TN", metrics.SENSORS_TASK], "timeout": 30},
               {"type": "run", "cmd": ["schtasks", "/Delete", "/TN", metrics.SENSORS_TASK, "/F"], "timeout": 30},
               # только своё: раньше удалялась вся папка Program Files\ScanHub — вместе со скриптом полной очистки памяти
               {"type": "remove", "path": metrics.SENSORS_SCRIPT},
               {"type": "remove", "path": os.path.join(metrics.AGENT_DATA, "sensors.json")}]
        if not system.memclean_installed():
            ops.append({"type": "rmtree", "path": pf_dir})
    res = deepscan.run_elevated(ops, timeout=300)
    metrics.METRICS.sensors_on = None          # перепроверить при следующем такте
    if enable:
        quiet.run(["schtasks", "/Run", "/TN", metrics.SENSORS_TASK])
    return {"enabled": metrics.sensors_installed(), "steps": [{"ok": r.get("ok"), "code": r.get("code"),
                                                               "out": (r.get("out") or r.get("error") or "")[-300:]} for r in res]}


def _hardware(refresh=False):
    path = os.path.join(DATA, "hardware.json")
    if not refresh:
        cached = load_json(path, None)
        if cached:
            return cached
    d = system.hardware()
    d["collected"] = now()
    save_json(path, d)
    return d


def _memclean_set(enable):
    """Полная очистка памяти: скрипт в Program Files (меняет только администратор) + задача с наивысшими правами."""
    pf_dir = os.path.dirname(system.MEMCLEAN_SCRIPT)
    if enable:
        tr = ('conhost.exe --headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File '
              f'"{system.MEMCLEAN_SCRIPT}"')
        ops = [{"type": "mkdir", "path": pf_dir},
               {"type": "copy", "src": os.path.join(ROOT, "agent", "memclean.ps1"), "dst": system.MEMCLEAN_SCRIPT},
               *_agent_data_ops(),
               {"type": "run", "cmd": ["schtasks", "/Create", "/TN", system.MEMCLEAN_TASK, "/TR", tr, "/SC", "ONCE",
                                       "/ST", "00:00", "/RL", "HIGHEST", "/F"], "timeout": 60},
               {"type": "run", "cmd": ["powershell", "-NoProfile", "-Command",
                                       "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                                       "-ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew; "
                                       "Set-ScheduledTask -TaskPath '\\ScanHub\\' -TaskName 'MemClean' -Settings $s | Out-Null"],
                "timeout": 60}]
    else:
        ops = [{"type": "run", "cmd": ["schtasks", "/Delete", "/TN", system.MEMCLEAN_TASK, "/F"], "timeout": 30},
               {"type": "remove", "path": system.MEMCLEAN_SCRIPT},
               {"type": "remove", "path": system.MEMCLEAN_JSON}]
    deepscan.run_elevated(ops, timeout=300)
    if metrics:
        metrics.METRICS.memclean_on = None
    return {"enabled": system.memclean_installed()}


def _with_rp(desc, fn, args):
    """Перед изменением системы — точка восстановления (если пользователь не снял галочку и защита системы включена)."""
    def run():
        rp = None
        if args.get("restore_point"):
            st = tweaks.restore_status()
            if st["enabled"]:
                try:
                    rp = tweaks.restore_create(deepscan.run_elevated, desc)
                except PermissionError:
                    rp = {"status": "error", "text": "UAC отменён — точка восстановления не создана"}
            else:
                rp = {"status": "off", "text": "защита системы выключена — точка восстановления не создана"}
        res = fn()
        if isinstance(res, dict):
            res["restore_point"] = rp
        return res
    return run


def _last(name):
    t = TASKS.get(name) or {}
    return t.get("result") if t.get("status") == "done" else None


def _only_found(name, args):
    """Удаляющие и меняющие действия — только над тем, что ScanHub сам нашёл последней проверкой.

    Защищает и от ошибки в окне, и от запроса к серверу в обход окна: иначе «остатком программы» можно было бы
    передать C:\\Windows, а ScanHub удалил бы его с правами администратора. Флаги (нужны ли права, тип) берём
    с сервера, а не из запроса."""
    def keep(values, allowed, what):
        allowed = set(allowed)
        if any(v not in allowed for v in values):
            raise RuntimeError(f"{what}: этого нет в результатах последней проверки — обнови список и попробуй снова")

    a = dict(args)
    if name in ("leftovers_remove", "leftovers_delay"):
        known = {(i["kind"], i["path"]): i for src in ("uninstall", "force_remove")
                 for i in (_last(src) or {}).get("leftovers", [])}
        keep([(i.get("kind"), i.get("path")) for i in a.get("items", [])], known, "остаток программы")
        a["items"] = [known[(i["kind"], i["path"])] for i in a.get("items", [])]
    elif name == "shortcuts_remove":
        keep(a.get("paths", []), [b["path"] for b in (_last("shortcuts") or {}).get("broken", [])], "ярлык")
    elif name == "drvstore_remove":
        keep(a.get("oems", []), [p["oem"] for p in (_last("drvstore") or {}).get("old", [])], "пакет драйвера")
    elif name == "empty_remove":
        keep(a.get("paths", []), [f["path"] for f in (_last("empty") or {}).get("folders", [])], "пустая папка")
    elif name == "recycle":
        fd = (_last("junk_scan") or {}).get("finds") or {}
        keep(a.get("paths", []), [f["path"] for f in (_last("disk_analyze") or {}).get("big", [])] +
             [p for g in (_last("dups") or {}).get("groups", []) for p in g["paths"]] +
             [f["path"] for k in ("installers", "big") for f in fd.get(k, [])] +
             [x["target"] for x in _hunter_actions("recycle")], "файл")
    elif name == "appx_remove":
        keep(a.get("fulls", []), [x["full"] for x in (_last("appx") or [])], "приложение")
    elif name == "firewall_set":
        ids = a.get("ids") or a.get("id")
        keep(ids if isinstance(ids, list) else [ids], [r["id"] for r in (_last("firewall") or {}).get("rules", [])], "правило брандмауэра")
    elif name == "firewall_remove":            # удалять — только правила, у которых проверка не нашла программу
        keep(a.get("ids") or [], [r["id"] for r in (_last("firewall") or {}).get("rules", []) if tweaks.ORPHAN_FLAG in r.get("flags", [])],
             "правило от удалённой программы")
    elif name == "ctx_set" and not str(a.get("id", "")).startswith("classic|"):
        keep([a.get("id")], [i["id"] for i in (_last("ctx") or {}).get("items", [])], "пункт меню")
    elif name == "startup_set":
        keep([a.get("id")], [i["id"] for i in (_last("startup") or {}).get("items", [])], "запись автозагрузки")
    elif name == "envpath_fix":
        keep([(x.get("scope"), x.get("entry")) for x in a.get("remove", [])],
             [(e["scope"], e["entry"]) for e in (_last("envpath") or {}).get("entries", []) if e.get("problem")], "запись PATH")
    elif name == "shred":
        if any(os.path.normpath(p) not in PICKED for p in a.get("paths", [])):
            raise RuntimeError("шредер уничтожает только то, что ты сам выбрал в окне выбора файла или папки")
    elif name == "quarantine":
        found = {f["path"] for j in list(jobs.values()) for f in (j.get("found") or [])}
        found |= {f["path"] for j in list(jobs.values()) for s in (j.get("steps") or []) for f in (s.get("files") or [])}
        found |= {f["path"] for i in (load_json(ULTRA_FILE, None) or {}).get("todo", []) for f in (i.get("files") or [])}
        found |= {x["target"] for x in _hunter_actions("quarantine")}
        keep([f.get("path") for f in a.get("files", [])], found, "файл для карантина")
    elif name == "hunter_task_set":
        if a.get("enable"):                        # включить обратно — только то, что отключил сам ScanHub
            allowed = [(r.get("args") or {}).get("task") for r in load_json(CHANGES_FILE, []) if r.get("task") == name]
        else:
            allowed = [x["target"] for x in _hunter_actions("disable_task")]
        keep([a.get("task")], allowed, "задача Планировщика")
    return a


def _extra_install(prog):
    """Скачать все дополнительные сканеры, которые можно скачать автоматически (CureIt — только со страницы Dr.Web)."""
    import extra_av
    got, failed, skipped = [], [], []
    tv = {t["id"]: t for t in tools_view()}
    ids = [t for t in extra_av.SILENT + extra_av.GUI if t in tv]
    for i, tid in enumerate(ids):
        t = tv[tid]
        if t["source"]["type"] in ("manual", "system"):
            if not t["ready"]:
                skipped.append(t["name"])
            continue
        if t["ready"] and not t.get("stale") and not t.get("update_available"):
            got.append(t["name"])
            continue
        prog(f"{round(i / len(ids) * 100)}% · скачиваю {t['name']}")
        (got if _install_wait(tid) else failed).append(t["name"])
    return {"ready": got, "failed": failed, "manual": skipped}


def _extra_remove():
    """Удалить скачанные дополнительные сканеры и их следы (одно окно UAC: часть следов создана с правами администратора)."""
    import extra_av
    tv = {t["id"]: t for t in tools_view()}
    paths = []
    for tid in extra_av.SILENT + ["eset"]:
        t = tv.get(tid)
        if t and t.get("exe_path"):
            paths += extra_av.traces(tid, t["exe_path"])
    paths = [p for p in dict.fromkeys(paths) if os.path.exists(p)]
    if not paths:
        return {"removed": [], "freed": 0}
    size = 0
    for p in paths:
        for root, _, files in (os.walk(p) if os.path.isdir(p) else [(os.path.dirname(p), [], [os.path.basename(p)])]):
            for f in files:
                try:
                    size += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    deepscan.run_elevated([{"type": "remove" if os.path.isfile(p) else "rmtree", "path": p} for p in paths])
    left = [p for p in paths if os.path.exists(p)]
    return {"removed": [p for p in paths if p not in left], "left": left, "freed": size}


def _scanner_payload(ids):
    """«Спросить у ИИ» в окне сканера: итог только этого сканера, чем он проверяет и одной строкой — что сказали соседи."""
    import summary
    text = summary.check_summary(jobs, ids, None, "", None, VERSION)["text"]
    j = jobs[ids[0]]
    how = next((m.get("how") or "" for m in registry() if m["id"] == j["tool"]), "")
    near = [f"{x.get('tool_name')} — {(x.get('verdict') or ['', ''])[1] or (x.get('verdict') or [''])[0]}" for x in list(jobs.values())
            if j.get("batch") and x.get("batch") == j["batch"] and x["id"] != j["id"] and x.get("status") != "running"]
    head = f"Сканер, о котором спрашивают: {j.get('tool_name')}\nКак он проверяет: {how}\n"
    if near:
        head += "Остальные сканеры той же проверки: " + "; ".join(near) + "\n"
    # ищем в интернете, только если сканер что-то нашёл: название находки объясняет, почему он насторожился
    q = []
    if (j.get("verdict") or [""])[0] in ("threat", "suspicious"):
        q = [f"{e['e']} {e['r']}" for d in j.get("details") or [] if isinstance(d, dict) for e in d.get("engines") or []
             if e.get("c") in ("malicious", "suspicious") and e.get("r")][:2]
    return {"context": head + "\n" + text, "queries": q, "scope": "scanner"}


OPINIONS = {}                                               # проверка → запрос к ИИ: своё мнение о файле, пока сканеры работают
_opinion_lock = threading.Lock()


def _opinion_start(batch, target):
    """ИИ смотрит файл сам, одновременно со сканерами и не зная их ответов."""
    cfg_ = config()
    if not cfg_.get("ai_provider") or cfg_.get("ai_verdict") is False or cfg_.get("ai_files") == "off" or not aiview.fits(target):
        return None
    with _opinion_lock:
        if batch in OPINIONS:
            return OPINIONS[batch]
        while len(OPINIONS) > 60:
            OPINIONS.pop(next(iter(OPINIONS)))
        try:
            OPINIONS[batch] = assistant.start("opinion", {"path": target}, cfg_)["id"]
        except Exception as e:                             # без мнения проверка всё равно идёт
            report.record("мнение ИИ", e)
            OPINIONS[batch] = None
        return OPINIONS[batch]


def _verdict_payload(body):
    """«Финальный вывод»: сводка проверки (то же, что «Сводка для ИИ», с обезличиванием) и что искать в интернете."""
    import hashlib
    import summary
    scope = body.get("scope")
    queries = []
    if scope == "deep":
        dj = jobs.get(str(body.get("deep") or "")) or next((j for j in reversed(list(jobs.values())) if j["tool"] == "deep"), None)
        text = summary.deep_summary(dj, VERSION)["text"]
        for s in (dj or {}).get("steps") or []:
            if s.get("verdict") in ("threat", "suspicious"):
                queries += [os.path.basename(f["path"]) for f in s.get("files") or [] if f.get("path")]
    elif scope == "ultra":
        text = summary.ultra_summary(VERSION)["text"]
    else:
        ids = [str(j) for j in body.get("jobs") or []]
        recall(ids)
        target = str(body.get("target") or "")
        if scope == "scanner":                         # вопрос про один сканер из его окна
            return _scanner_payload(ids[:1])
        text = summary.check_summary(jobs, ids, body.get("verdict"), target, body.get("excluded"), VERSION)["text"]
        if target:
            queries.append(os.path.basename(target.rstrip("\\")))
            if os.path.isfile(target) and os.path.getsize(target) <= 512 * 2 ** 20:
                h = hashlib.sha256()
                with open(target, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                queries.append(h.hexdigest())
        for j in ids:                                  # файлы, по которым был хоть один сигнал
            for d in (jobs.get(j) or {}).get("details") or []:
                if isinstance(d, dict) and d.get("verdict") in ("threat", "suspicious") and d.get("name"):
                    queries.append(os.path.basename(d["name"]))
    # тревог нет и антивирусы действительно посмотрели: агенту незачем долго искать
    rows = [jobs.get(j) or {} for j in ids] if scope not in ("deep", "ultra") else []
    calm = sum((r.get("verdict") or [""])[0] == "clean" for r in rows) >= 2 and not any(
        (r.get("verdict") or [""])[0] in ("threat", "suspicious")
        or any(isinstance(d, dict) and (d.get("verdict") in ("threat", "suspicious") or d.get("positives") or d.get("suspicious") or d.get("malicious"))
               for d in r.get("details") or []) for r in rows)
    # короткий путь — только для знакомого файла: его целиком смотрели антивирусы VirusTotal или у него действительная подпись
    calm = calm and any((r.get("verdict") or [""])[0] == "clean" and (r.get("tool") == "signature" or r.get("tool") == "virustotal" and any(
        isinstance(d, dict) and not d.get("missing") and not d.get("part") and (d.get("total") or 0) >= 40 for d in r.get("details") or [])) for r in rows)
    seen, q = set(), []
    for x in queries:
        if x and x.lower() not in seen:
            seen.add(x.lower())
            q.append(x)
    op = None
    if rows and os.path.isfile(target):
        op = _opinion_start(rows[0].get("batch") or "one:" + ids[0], target)
    return {"context": text, "queries": q[:4], "calm": calm, "opinion": op, "scope": scope if scope in ("deep", "ultra") else "check"}


def _summary_save(kind, private):
    import summary
    path = summary.save_copy(kind, private)
    subprocess.Popen(["explorer", "/select,", path])
    return {"path": path}


def _task_fn(name, args):
    args = _only_found(name, args)
    run_el = deepscan.run_elevated
    prog = args.get("_prog") or (lambda s: None)
    path = args.get("path") or ""
    lazy = {
        # ---- очистка и место на диске
        "prepare": lambda: prepare(prog, args.get("_cancel") or (lambda: False), bool(args.get("trails"))),
        # ---- дополнительные антивирусы: скачать все одной кнопкой / удалить скачанные со следами
        "extra_install": lambda: _extra_install(prog),
        "extra_remove": lambda: _extra_remove(),
        # ---- сводки для второго мнения ИИ
        "check_summary": lambda: recall(args.get("jobs") or []) or __import__("summary").check_summary(jobs, [str(j) for j in args.get("jobs") or []], args.get("verdict"),
                                                                    str(args.get("target") or ""), args.get("excluded"), VERSION),
        "pc_summary": lambda: __import__("summary").pc_summary(prog, VERSION),
        "ultra_summary": lambda: __import__("summary").ultra_summary(VERSION),
        "deep_summary": lambda: __import__("summary").deep_summary(
            jobs.get(str(args.get("deep") or "")) or next((j for j in reversed(list(jobs.values())) if j["tool"] == "deep"), None), VERSION),
        "summary_save": lambda: _summary_save(args.get("kind") if args.get("kind") in ("check", "pc", "ultra", "deep") else "check", args.get("private", True) is not False),
        "junk_scan": lambda: pcclean.junk_scan(),
        "junk_clean": lambda: pcclean.junk_clean(list(args.get("ids", [])), run_el, prog,
                                                 {c["id"]: c.get("size", 0) for c in (_last("junk_scan") or {}).get("categories", [])}),
        "disk_analyze": lambda: pcclean.analyze(path or "C:\\", prog),
        "dups": lambda: pcclean.duplicates(path, int(args.get("min_mb", 1)) * 2 ** 20, prog),
        "empty": lambda: pcclean.empty_folders(path, prog),
        "empty_remove": lambda: pcclean.remove_empty(list(args.get("paths", []))),
        "recycle": lambda: dict(zip(("removed", "errors"), pcclean.to_recycle(list(args.get("paths", []))))),
        "shortcuts": pcclean.shortcuts_scan,
        "shortcuts_remove": lambda: pcclean.shortcuts_remove(list(args.get("paths", [])), run_el),
        "envpath": pcclean.path_scan,
        "envpath_fix": _with_rp("очистка PATH", lambda: pcclean.path_fix(list(args.get("remove", [])), run_el), args),
        "drvstore": pcclean.drivers_scan,
        "drvstore_remove": _with_rp("удаление старых драйверов", lambda: pcclean.drivers_remove(list(args.get("oems", [])), run_el), args),
        "shred": lambda: pcclean.shred(list(args.get("paths", [])), prog),
        "media": lambda: pcclean.media_type(path) or {},
        # ---- программы
        "programs": uninstall.programs,
        "uninstall": lambda: uninstall.uninstall(args["key"], prog, bool(args.get("elevated")), args.get("_cancel")),
        "leftovers_remove": _with_rp("удаление остатков программы", lambda: uninstall.remove_leftovers(list(args.get("items", [])), run_el), args),
        "force_remove": lambda: uninstall.force_remove(args["key"], run_el),
        "force_remove_many": lambda: uninstall.force_remove_many([str(k) for k in args.get("keys", [])][:50], run_el),
        "file_why": lambda: assistant.t_file_info(str(args.get("path", "")), True, {**config(), "ai_files": "meta"}),
        "leftovers_delay": lambda: uninstall.delete_on_reboot(list(args.get("items", [])), run_el),
        "appx": tweaks.appx_list,
        "appx_remove": lambda: tweaks.appx_remove(list(args.get("fulls", []))),
        "winget": lambda: _winget_list(),
        "upd_ignore": lambda: _upd_ignore(str(args.get("id", ""))),
        # ---- приватность и система
        "privacy": tweaks.privacy_status,
        "privacy_apply": _with_rp("настройки приватности", lambda: {"items": tweaks.privacy_apply(list(args.get("ids", [])), run_el)}, args),
        "privacy_revert": lambda: {"items": tweaks.privacy_revert(list(args.get("ids", [])), run_el)},
        "security": tweaks.security_status,
        "security_apply": _with_rp("настройки защиты Windows", lambda: {"items": tweaks.security_apply(list(args.get("ids", [])), run_el)}, args),
        "security_revert": lambda: {"items": tweaks.security_revert(list(args.get("ids", [])), run_el)},
        "ctx": tweaks.ctx_scan,
        "ctx_set": _with_rp("контекстное меню", lambda: {"ok": tweaks.ctx_set(args["id"], bool(args.get("enable")), run_el)}, args),
        "explorer_restart": lambda: {"ok": tweaks.restart_explorer()},
        "game": tweaks.game_status,
        "game_on": lambda: tweaks.game_on(list(args.get("opts", [])), run_el,
                                         lambda: system.mem_full() if system.memclean_installed() else system.mem_quick()),
        "game_off": lambda: tweaks.game_off(run_el),
        "firewall": tweaks.firewall_audit,
        "firewall_set": lambda: {"ok": tweaks.firewall_set(args.get("ids") or args["id"], bool(args.get("enable")), run_el)},
        "firewall_remove": lambda: tweaks.firewall_remove(args.get("ids") or [], run_el),
        "ext_open": lambda: __import__("browsers").open_extension(_find_ext(args)),
        "ai_delete": lambda: assistant.review_delete(str(args.get("job", "")), [str(x) for x in args.get("paths") or []][:200],
                                                     bool(args.get("permanent")), bool(args.get("admin")), run_el, bool(args.get("later"))),
        "startup": tweaks.startup_list,
        "startup_set": lambda: {"ok": tweaks.startup_set(args["id"], bool(args.get("enable")), run_el)},
        "boot_trace": lambda: tweaks.boot_trace(run_el),
        "restore": tweaks.restore_status,
        "restore_create": lambda: tweaks.restore_create(run_el),
        "restore_enable": lambda: tweaks.restore_enable(run_el),
        "trim": lambda: tweaks.trim_now(run_el),
        # ---- сбои и ошибки
        "diag": lambda: _diag(int(args.get("days", 30))),
        "runtimes": lambda: {"items": diag.runtimes()},
        "driver_disable": lambda: _driver_toggle(str(args.get("service", "")), True, run_el),
        "driver_restore": lambda: _driver_toggle(str(args.get("service", "")), False, run_el),
        # 2.5: драйвер из скачанного файла (только если он для устройства с ошибкой) и службы обычных функций — «Сделай сам» агента
        "driver_install": lambda: __import__("drvfix").install(str(args.get("path", "")), run_el),
        "service_set": lambda: __import__("drvfix").service_set(str(args.get("name", "")), run_el, str(args.get("mode", "")), bool(args.get("stop"))),
        "net_diag": lambda: __import__("netdiag").run(prog, speed=args.get("speed", True) is not False),
        "app_links": lambda: app_links(False),
        "app_links_create": lambda: app_links(True),
        "health_history": lambda: (__import__("health_history").snapshot(bool(args.get("force"))), __import__("health_history").view())[1],
        "crash_fix": lambda: __import__("fixhelp").crash_fix(str(args.get("app", "")), str(args.get("path", "")), system.installed_apps(),
                                                             (_last("winget") or {}).get("apps") or system.winget_upgrades()),
        "browsers": lambda: __import__("browsers").audit(),
        "fixplan": lambda: __import__("fixes").build(_task_wait, _last, load_json(ULTRA_FILE, None), prog),
        # ---- карантин
        "quarantine_list": lambda: {"items": yarascan.q_list()},
        "quarantine": lambda: _quarantine(list(args.get("files", []))),
        "q_restore": lambda: {"path": yarascan.q_restore(args["id"]), "items": yarascan.q_list()},
        "q_delete": lambda: {"ok": yarascan.q_delete(args["id"]), "items": yarascan.q_list()},
        # ---- свой сканер майнеров и закрепления
        "hunter": lambda: _hunter(args.get("mode"), prog, args.get("_cancel"), bool(args.get("admin")), run_el),
        "hunter_ignore": lambda: _hunter_ignore(str(args.get("id", ""))),
        "hunter_unignore": _hunter_unignore,
        "hunter_kill": lambda: _hunter_kill(int(args.get("pid") or 0)),
        "hunter_task_set": lambda: _hunter_task_set(str(args.get("task", "")), bool(args.get("enable")), run_el),
    }
    if name in lazy:
        return lazy[name]
    return {
        "autoruns": system.autoruns,
        "network": system.network,
        "drivers": system.drivers,
        "driver_updates": system.driver_updates,
        "health": system.health,
        "apps": system.installed_apps,
        "hosts": system.hosts_status,
        "hosts_set": lambda: _hosts_set(bool(args.get("enable"))),
        "watch": system.watch_status,
        "watch_set": lambda: system.watch_set(bool(args.get("enable"))),
        "sysfiles": lambda: deepscan.sysfiles_check(sfc=args.get("sfc", True), disk=bool(args.get("disk"))),
        "noise": lambda: metrics.METRICS.noise_report(),
        "hardware": lambda: _hardware(bool(args.get("refresh"))),
        "devices": lambda: __import__("devices").check(),
        "phone_status": lambda: __import__("phone").status(),
        "phone_last": lambda: __import__("phone").last() or {},
        "phone_install": lambda: __import__("phone").install(prog),
        "phone_scan": lambda: __import__("phone").scan(args.get("serial"), prog, config().get("virustotal_key")),
        "phone_open": lambda: __import__("phone").open_app(str(args.get("pkg", ""))),
        "phone_uninstall": lambda: __import__("phone").uninstall(str(args.get("pkg", ""))),
        "phone_a11y_off": lambda: __import__("phone").a11y_off(str(args.get("pkg", ""))),
        "device_fix": lambda: __import__("devices").fix(str(args.get("kind", ""))),
        "hwcheck": lambda: hwcheck.check(metrics.METRICS.snapshot() if metrics else None, load_json(os.path.join(DATA, "diag.json"), None)),
        "mem_quick": system.mem_quick,
        "mem_full": system.mem_full,
        "memclean_set": lambda: _memclean_set(bool(args.get("enable"))),
        "changes": lambda: journal_view(),
        "change_undo": lambda: journal_undo(str(args.get("id", "")), run_el),
        "sensors_set": lambda: _sensors_set(bool(args.get("enable"))),
    }[name]


def _winget_list():
    """Устаревшие программы; версии, которые ScanHub или человек решили не ставить, помечены ignored (окно прячет их в «Скрытые»)."""
    import updates
    apps = system.winget_upgrades()
    for a in apps or []:
        if updates.ignored(a):
            a["ignored"] = (updates.ignore_list().get(a["id"]) or {}).get("why") or "ты попросил не предлагать"
    return {"apps": apps}


def _upd_ignore(pid):
    """«Больше не предлагать» / «Вернуть»: только для программы из последнего списка winget."""
    import updates
    a = next((x for x in (_last("winget") or {}).get("apps") or [] if x["id"] == pid), None)
    if not a:
        raise RuntimeError("этой программы нет в списке — нажми «Проверить снова»")
    d = updates.ignore_list()
    if updates.ignored(a):
        d.pop(pid, None)
        quiet.save_json(updates.IGNORE, d, indent=1)
        a.pop("ignored", None)
    else:
        updates.ignore_add(pid, a["available"], "ты попросил не предлагать это обновление")
        a["ignored"] = "ты попросил не предлагать это обновление"
    return {"apps": (_last("winget") or {}).get("apps")}


def _find_ext(a):
    """Открыть можно только расширение из последней проверки браузеров."""
    for e in (_last("browsers") or {}).get("extensions", []):
        if e.get("browser") == a.get("browser") and e.get("id") == a.get("id") and (e.get("profile_dir") or "") == (a.get("profile_dir") or ""):
            return e
    raise RuntimeError("этого расширения нет в последней проверке — нажми «Проверить снова»")


def _driver_toggle(service, disable, run_el):
    """Отключить/вернуть только тот драйвер, который проверка нашла уязвимым (LOLDrivers), — не любую службу."""
    if not re.fullmatch(r"[\w.\-]{1,64}", service):
        raise RuntimeError("неверное имя службы")
    if disable:
        hits = intel.check_drivers(lambda s: None, update=False)["hits"]
        if not any((h.get("service") or "").lower() == service.lower() for h in hits):
            raise RuntimeError("этот драйвер не найден среди уязвимых — отключать его ScanHub не будет")
        return tweaks.driver_disable(service, run_el)
    return tweaks.driver_restore(service, run_el)


_LIVE = {}


def _live_activity(job):
    """Доказательство, что проверка не зависла: когда журнал последний раз пополнялся и что делает процесс сканера
    (процессор, сколько прочитано с диска). Процесс psutil держим между запросами — иначе загрузку процессора не посчитать."""
    n, t = len(job.get("lines") or []), time.time()
    last = _LIVE.setdefault(("lines", job["id"]), [n, t])
    if n != last[0]:
        last[:] = [n, t]
    out = {"quiet_s": round(t - last[1])}
    pid = job.get("pid")
    if pid and metrics:
        try:
            import psutil
            pr = _LIVE.get(("proc", pid))
            if not pr:
                pr = _LIVE[("proc", pid)] = psutil.Process(pid)
                pr.cpu_percent(None)
            kids = pr.children(recursive=True)
            procs = [pr] + kids
            cpu = 0.0
            for q in procs:
                key = ("proc", q.pid)
                if key not in _LIVE:
                    _LIVE[key] = q
                    q.cpu_percent(None)
                cpu += _LIVE[key].cpu_percent(None)
            busy = max(procs, key=lambda q: q.memory_info().rss)      # сам сканер обычно самый «тяжёлый» из дерева процессов
            io = sum((q.io_counters().read_bytes for q in procs), 0)
            out.update(name=busy.name(), cpu=round(cpu / (psutil.cpu_count() or 1), 1), read=io,
                       mem=sum(q.memory_info().rss for q in procs), since=pr.create_time())
        except Exception:
            pass
    if len(_LIVE) > 200:
        _LIVE.clear()
    return out


def _diag(days):
    r = diag.analyze(max(1, min(days, 365)))
    try:
        import appinfo
        appinfo.annotate(r)                       # «что это за программа» у вылетов, зависаний и утечек
    except Exception as e:
        report.record("appinfo", e)
    save_json(os.path.join(DATA, "diag.json"), r)
    return r


def _quarantine(files):
    done, errors = [], []
    for f in files:
        try:
            done.append(yarascan.quarantine(f["path"], f.get("name", ""), f.get("engine", "")))
        except PermissionError:
            errors.append(f"{os.path.basename(f['path'])}: нет доступа (файл используется или нужен администратор)")
        except Exception as e:
            errors.append(f"{os.path.basename(f['path'])}: {e}")
    return {"moved": len(done), "errors": errors, "items": yarascan.q_list()}


# ---------------------------------------------------------------- свой сканер майнеров и закрепления (hunter.py)

def _hunter_actions(kind):
    """Цели действий одного вида из последней проверки сканера — только над ними сервер что-то делает."""
    return [a for f in (_last("hunter") or {}).get("findings", []) for a in f.get("actions", []) if a.get("kind") == kind]


def _hunter_link(r):
    """Автозапуск из реестра и папок отключается тем же отменяемым переключателем, что в «Программы → Автозагрузка»:
    находим запись в его списке и запоминаем её id в действии."""
    acts = [a for f in r.get("findings", []) for a in f.get("actions", []) if a.get("kind") == "disable_autorun"]
    if not acts:
        return
    st = tweaks.startup_list()
    TASKS["startup"] = {"name": "startup", "status": "done", "result": st, "finished": now()}
    ids = {i["id"] for i in st.get("items", [])}
    pdata = os.environ.get("ProgramData", r"C:\ProgramData").lower()
    for a in acts:
        t = a.get("target") or {}
        where, name = str(t.get("where") or ""), str(t.get("name") or "")
        sid = None
        if t.get("kind") == "Реестр" and where[:4] in ("HKCU", "HKLM"):
            sub = "Run32" if "wow6432" in where.lower() else "Run" if where.lower().endswith("\\run") else None
            sid = sub and f"{where[:4]}|{sub}|{name}"
        elif t.get("kind") == "Папка автозагрузки":
            sid = f"{'HKLM' if where.lower().startswith(pdata) else 'HKCU'}|StartupFolder|{name}"
        if sid in ids:
            a["startup_id"] = sid


def _hunter(mode, prog, cancel, admin=False, run_el=None):
    import hunter
    def emit(s):
        s = str(s).strip()
        if s:
            prog(s[:160])
    admin_out = None
    if admin and run_el:                # исключения Защитника читаются только администратором — одно окно UAC
        prog("читаю исключения Защитника Windows — подтверди окно UAC")
        res = run_el([{"type": "run", "cmd": ["powershell", "-NoProfile", "-Command", deepscan.DEFENDER_PREFS], "timeout": 120}])
        admin_out = res[0].get("out", "") if res and res[0].get("ok") else None
        if admin_out is None:
            raise RuntimeError("окно UAC отменено — исключения Защитника не проверены")
    r = hunter.scan("deep" if mode == "deep" else "quick", emit=emit, stopped=cancel or (lambda: False), admin_out=admin_out)
    r["mode"] = "deep" if mode == "deep" else "quick"
    r["at"] = now()
    _hunter_link(r)
    return r


def _hunter_ignore(fid):
    """«Это был я»: скрыть находку из последней проверки (вернётся, если станет серьёзнее)."""
    import hunter
    last = _last("hunter") or {}
    f = next((x for x in last.get("findings", []) if x["id"] == fid), None)
    if not f:
        raise RuntimeError("этой находки нет в последней проверке")
    d = hunter.load_ignored()
    d[fid] = {"title": f["title"], "level": f["level"], "at": now()}
    hunter.set_ignored(d)
    last["findings"] = [x for x in last["findings"] if x["id"] != fid]
    last.setdefault("stats", {}).setdefault("hidden", []).append({"id": fid, "title": f["title"]})
    last["verdict"], last["label"], _ = hunter.summarize(last["findings"])
    return last


def _hunter_unignore():
    import hunter
    hunter.set_ignored({})
    return {"ok": True}


def _hunter_kill(pid):
    """Остановить процесс из находки сканера: только тот pid, что он нашёл, и только если это всё ещё тот же файл."""
    act = next((a for a in _hunter_actions("kill") if a.get("target") == pid), None)
    if not act:
        raise RuntimeError("этого процесса нет в последней проверке — запусти проверку ещё раз")
    want = next((f.get("path") for f in _last("hunter")["findings"] if act in f.get("actions", [])), "")
    import psutil
    try:
        p = psutil.Process(pid)
        if want and os.path.normcase(p.exe() or "") != os.path.normcase(want):
            raise RuntimeError("процесс уже завершился, а его номер занял другой — ничего не трогаю")
        p.kill()
    except psutil.NoSuchProcess:
        return {"ok": True, "already": True}
    except psutil.AccessDenied:
        raise RuntimeError("Windows не даёт остановить этот процесс без прав администратора — отключи его автозапуск и перезагрузи ПК")
    return {"ok": True}


def _hunter_task_set(tn, enable, run_el):
    """Отключить или включить задачу Планировщика (сначала без прав администратора, не вышло — через UAC)."""
    cmd = ["schtasks", "/Change", "/TN", tn, "/ENABLE" if enable else "/DISABLE"]
    r = subprocess.run(cmd, capture_output=True, timeout=60, creationflags=0x08000000)
    if r.returncode != 0:
        res = run_el([{"type": "run", "cmd": cmd, "timeout": 60}])
        if not (res and res[0].get("ok") and res[0].get("code") == 0):
            raise RuntimeError("не получилось — окно UAC отменено или такой задачи уже нет")
    return {"ok": True}



# ---------------------------------------------------------------- журнал изменений: что ScanHub поменял и как вернуть

CHANGES_FILE = os.path.join(DATA, "changes.json")
_changes_lock = threading.Lock()
# задача → (заголовок, как отменить: (обратная задача, её аргументы, список, по которому сервер проверяет id) | особая отмена | None)
CHANGE_TASKS = {
    "privacy_apply": "Приватность: выключено", "privacy_revert": "Приватность: возвращено как было",
    "security_apply": "Защита Windows: включено", "security_revert": "Защита Windows: возвращено как было",
    "ctx_set": "Меню правой кнопки", "game_on": "Игровой режим включён", "game_off": "Игровой режим выключен",
    "firewall_set": "Брандмауэр", "firewall_remove": "Брандмауэр: удалены правила от удалённых программ", "startup_set": "Автозагрузка", "driver_disable": "Отключён уязвимый драйвер",
    "driver_restore": "Драйвер включён обратно", "hosts_set": "Блокировка майнинг-сайтов (файл hosts)",
    "watch_set": "Сторож (проверка раз в 15 минут)", "memclean_set": "Полная очистка памяти", "sensors_set": "Датчики Lenovo",
    "device_fix": "Устройства: настройка Windows",
    "phone_uninstall": "Телефон: удалено приложение", "phone_a11y_off": "Телефон: снят доступ к спец. возможностям",
    "envpath_fix": "PATH: убраны лишние записи", "shortcuts_remove": "Удалены битые ярлыки",
    "force_remove": "Удалена запись программы из списка установленных", "force_remove_many": "Удалены записи удалённых программ",
    "uninstall": "Удалена программа", "leftovers_remove": "Удалены остатки программы", "leftovers_delay": "Остатки удалятся при перезагрузке",
    "appx_remove": "Удалены встроенные приложения Windows", "junk_clean": "Очистка мусора и кэшей", "cleanup_run": "Очистка",
    "empty_remove": "Удалены пустые папки", "recycle": "Файлы перемещены в Корзину", "ai_delete": "Удалено по проверке агента", "drvstore_remove": "Удалены старые драйверы",
    "shred": "Файлы уничтожены шредером", "restore_enable": "Включена защита системы", "restore_create": "Создана точка восстановления",
    "quarantine": "Файлы перемещены в карантин", "q_restore": "Файл возвращён из карантина", "q_delete": "Файл удалён из карантина навсегда",
    "app_links_create": "Созданы ярлыки ScanHub", "hunter_task_set": "Задача Планировщика",
    "driver_install": "Установлен драйвер устройства", "service_set": "Служба Windows",
}
_flip = lambda a: not a.get("enable")
UNDO = {
    "privacy_apply": ("privacy_revert", lambda a, r: {"ids": a.get("ids", [])}, None),
    "security_apply": ("security_revert", lambda a, r: {"ids": a.get("ids", [])}, None),
    "ctx_set": ("ctx_set", lambda a, r: {"id": a.get("id"), "enable": _flip(a)}, "ctx"),
    "game_on": ("game_off", lambda a, r: {}, None),
    "firewall_set": ("firewall_set", lambda a, r: {**({"ids": a["ids"]} if a.get("ids") else {"id": a.get("id")}), "enable": _flip(a)}, "firewall"),
    "startup_set": ("startup_set", lambda a, r: {"id": a.get("id"), "enable": _flip(a)}, "startup"),
    "driver_disable": ("driver_restore", lambda a, r: {"service": a.get("service")}, None),
    "hosts_set": ("hosts_set", lambda a, r: {"enable": _flip(a)}, None),
    "watch_set": ("watch_set", lambda a, r: {"enable": _flip(a)}, None),
    "memclean_set": ("memclean_set", lambda a, r: {"enable": _flip(a)}, None),
    "sensors_set": ("sensors_set", lambda a, r: {"enable": _flip(a)}, None),
    "hunter_task_set": ("hunter_task_set", lambda a, r: {"task": a.get("task"), "enable": _flip(a)}, None),
    "service_set": ("service_set", lambda a, r: {"name": a.get("name"), "mode": (r or {}).get("было") or "demand", "stop": True}, None),
    "envpath_fix": ("@path", None, None), "shortcuts_remove": ("@shortcuts", None, None),
    "force_remove": ("@reg", None, None), "force_remove_many": ("@reg", None, None), "leftovers_remove": ("@reg", None, None),
}
HOW = {
    "driver_install": "Вернуть: Диспетчер устройств → это устройство → Свойства → Драйвер → «Откатить» (или «Удалить устройство» с галочкой «Удалить драйвер»).",
    "uninstall": "Вернуть: поставь программу заново с её официального сайта.",
    "appx_remove": "Вернуть: найди приложение в Microsoft Store и установи снова.",
    "recycle": "Вернуть: открой Корзину Windows → правой кнопкой по файлу → «Восстановить».",
    "ai_delete": "Если удалялось в Корзину — открой Корзину Windows → правой кнопкой по файлу → «Восстановить». Удалённое навсегда вернуть нельзя.",
    "quarantine": "Вернуть: «Защита от вирусов → Карантин» → «Вернуть».",
    "restore_create": "", "restore_enable": "Выключить: «Приватность → Точки восстановления».", "app_links_create": "",
    "q_restore": "", "game_off": "", "driver_restore": "", "privacy_revert": "", "security_revert": "",
    "phone_uninstall": "Вернуть: поставь приложение заново из магазина на телефоне.",
    "phone_a11y_off": "Вернуть: на телефоне «Настройки → Спец. возможности» → приложение → включить.",
    "device_fix": "Вернуть: «Параметры Windows → Специальные возможности → Клавиатура» (залипание, фильтрация), «Bluetooth и устройства → Мышь» "
                  "(повышенная точность) или «Конфиденциальность → Микрофон/Камера».",
}
IRREVERSIBLE = "Это не отменяется: удалённое стёрто."


def _change_keys(name, a):
    """Что именно изменилось — по этим ключам новое изменение «перекрывает» старое (отменять старое уже нельзя)."""
    base = {"privacy_apply": "privacy", "privacy_revert": "privacy", "security_apply": "security", "security_revert": "security"}.get(name)
    if base:
        return [f"{base}:{i}" for i in a.get("ids", [])]
    if name in ("ctx_set", "startup_set"):
        return [f"{name}:{a.get('id')}"]
    if name == "firewall_set":
        return [f"fw:{i}" for i in (a.get("ids") or [a.get("id")])]
    if name in ("game_on", "game_off"):
        return ["game"]
    if name in ("driver_disable", "driver_restore"):
        return [f"drv:{a.get('service')}"]
    if name == "service_set":
        return [f"svc:{str(a.get('name')).lower()}"]
    if name == "hunter_task_set":
        return [f"task:{a.get('task')}"]
    if name in ("hosts_set", "watch_set", "memclean_set", "sensors_set"):
        return [name]
    return []


def _change_items(name, a, r):
    """Человеческие названия того, что изменилось (для списка)."""
    def find(src, ids, *fields):
        rows = _last(src) or {}
        rows = rows if isinstance(rows, list) else next((v for v in rows.values() if isinstance(v, list)), [])
        out = []
        for i in ids:
            row = next((x for x in rows if isinstance(x, dict) and x.get("id") == i), None)
            out.append(next((row.get(f) for f in fields if row and row.get(f)), str(i)))
        return out
    try:
        if name in ("privacy_apply", "privacy_revert"):
            t = {x["id"]: x["title"] for x in tweaks.PRIVACY}
            return [t.get(i, i) for i in a.get("ids", [])]
        if name in ("security_apply", "security_revert"):
            t = {x["id"]: x["title"] for x in tweaks.SECURITY}
            return [t.get(i, i) for i in a.get("ids", [])]
        if name == "ctx_set":
            return [("включён: " if a.get("enable") else "скрыт: ") + find("ctx", [a.get("id")], "name", "title", "text")[0]]
        if name == "startup_set":
            return [("включено: " if a.get("enable") else "выключено: ") + find("startup", [a.get("id")], "name", "title")[0]]
        if name == "firewall_set":
            return [("включено: " if a.get("enable") else "выключено: ") + x for x in find("firewall", a.get("ids") or [a.get("id")], "name", "title", "display")]
        if name in ("driver_disable", "driver_restore"):
            return [str(a.get("service"))]
        if name == "hunter_task_set":
            return [("включена: " if a.get("enable") else "отключена: ") + str(a.get("task"))]
        if name in ("phone_uninstall", "phone_a11y_off"):
            return [str(a.get("pkg", ""))]
        if name == "device_fix":
            return [{"filterkeys": "выключена фильтрация ввода", "stickykeys": "выключено залипание клавиш", "mouseaccel": "выключена повышенная точность указателя",
                     "privacy_microphone": "программам разрешён микрофон", "privacy_webcam": "программам разрешена камера"}.get(a.get("kind"), str(a.get("kind")))]
        if name in ("hosts_set", "watch_set", "memclean_set", "sensors_set"):
            return ["включено" if a.get("enable") else "выключено"]
        if name == "envpath_fix":
            return [x.get("entry", "") for x in a.get("remove", [])]
        if name in ("shortcuts_remove", "empty_remove", "recycle", "shred"):
            return [os.path.basename(p) or p for p in a.get("paths", [])]
        if name == "force_remove_many":
            return list((r or {}).get("names") or [])
        if name in ("force_remove", "uninstall"):
            return [(r or {}).get("name") or str(a.get("key", ""))]
        if name == "appx_remove":
            return [f.split("_")[0] for f in a.get("fulls", [])]
        if name == "junk_clean":
            return find("junk_scan", a.get("ids", []), "title", "name")
        if name in ("leftovers_remove", "leftovers_delay"):
            return [i.get("path", "") for i in a.get("items", [])]
        if name in ("quarantine",):
            return [os.path.basename(f.get("path", "")) for f in a.get("files", [])]
        if name == "ai_delete":
            return [d.get("path", "") for d in (r or {}).get("done", [])]
        if name == "driver_install":
            return list((r or {}).get("заработало") or []) or list((r or {}).get("драйверы") or [])
        if name == "service_set":
            return [("остановлена, как было: " if a.get("stop") else "включена: ") + str((r or {}).get("служба") or a.get("name"))]
    except Exception:
        pass
    return []


def journal_record(name, args, result, started):
    """Записать успешное изменение. Резервные копии, сделанные задачей, запоминаются для отмены."""
    if name not in CHANGE_TASKS:
        return
    if isinstance(result, dict) and result.get("ok") is False:     # 2.5: драйвер не подошёл, UAC отменён — ничего не менялось
        return
    t0 = time.mktime(time.strptime(started[:19], "%Y-%m-%dT%H:%M:%S")) - 2 if started else time.time() - 600
    backups = [p for p in glob.glob(os.path.join(DATA, "backups", "**", "*"), recursive=True)
               if os.path.isfile(p) and os.path.getmtime(p) >= t0]
    undo = UNDO.get(name)
    e = {"id": uuid.uuid4().hex[:10], "t": now(), "task": name, "title": CHANGE_TASKS[name], "items": _change_items(name, args, result)[:40],
         "keys": _change_keys(name, args), "args": args, "backups": backups[:60],
         "result": {k: v for k, v in (result or {}).items() if k in ("backup", "names", "removed", "freed", "было")} if isinstance(result, dict) else {},
         "undo": bool(undo), "how": HOW.get(name, "" if undo else IRREVERSIBLE)}
    if name == "shortcuts_remove" and not (result or {}).get("backup"):
        e["undo"] = False
    if name == "leftovers_remove":                 # вернуть можно только записи реестра: папки уже удалены
        e["undo"] = any(p.lower().endswith(".reg") for p in backups)
        e["how"] = "«Отменить» вернёт удалённые записи реестра; удалённые папки не вернутся." if e["undo"] else IRREVERSIBLE
    with _changes_lock:
        rows = load_json(CHANGES_FILE, [])
        for old in rows:                           # то же самое поменяли ещё раз — старую отмену больше не предлагаем
            if e["keys"] and set(old.get("keys") or []) & set(e["keys"]) and not old.get("undone"):
                old["superseded"] = True
        rows.insert(0, e)
        save_json(CHANGES_FILE, rows[:400])


def _reg_title(path):
    """Название программы или раздел реестра из резервной копии .reg (она в UTF-16)."""
    try:
        text = open(path, encoding="utf-16", errors="replace").read()
    except (OSError, UnicodeError):
        return os.path.basename(path)
    m = re.search(r'"DisplayName"="([^"]+)"', text) or re.search(r"^\[([^\]]+)\]", text, re.M)
    return m.group(1) if m else os.path.basename(path)


def journal_backfill():
    """Первый запуск журнала: изменения, сделанные раньше, восстанавливаются по резервным копиям в data\backups."""
    bak = os.path.join(DATA, "backups")
    stamp_t = lambda f: (lambda m: f"{m[1]}-{m[2]}-{m[3]}T{m[4]}:{m[5]}:{m[6]}" if m else now())(
        re.search(r"(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)", os.path.basename(f)))
    rows = []
    add = lambda task, t, items, backups, undo, how="", args=None, keys=None: rows.append(
        {"id": uuid.uuid4().hex[:10], "t": t, "task": task, "title": CHANGE_TASKS.get(task, task), "items": items[:40], "keys": keys or [],
         "args": args or {}, "backups": backups, "result": {}, "undo": undo, "how": how, "old": True})
    tw = load_json(os.path.join(bak, "tweaks.json"), {})
    t_tw = datetime.fromtimestamp(os.path.getmtime(os.path.join(bak, "tweaks.json"))).isoformat(timespec="seconds") if tw else now()
    for prefix, task in (("privacy", "privacy_apply"), ("security", "security_apply")):
        ids = [k.split(":", 1)[1] for k in tw if k.startswith(prefix + ":")]
        if ids:
            names = {x["id"]: x["title"] for x in (tweaks.PRIVACY if prefix == "privacy" else tweaks.SECURITY)}
            add(task, t_tw, [names.get(i, i) for i in ids], [], True, args={"ids": ids}, keys=[f"{prefix}:{i}" for i in ids])
    for k in tw:
        if k.startswith("drv:"):
            add("driver_disable", t_tw, [k[4:]], [], True, args={"service": k[4:]}, keys=[k])
    for f in sorted(glob.glob(os.path.join(bak, "uninstall-entry-*.reg"))):
        add("force_remove", stamp_t(f), [_reg_title(f)], [f], True)
    for f in sorted(glob.glob(os.path.join(bak, "reg-*.reg"))):
        add("leftovers_remove", stamp_t(f), [_reg_title(f)], [f], True, "«Отменить» вернёт удалённые записи реестра; удалённые папки не вернутся.")
    for f in sorted(glob.glob(os.path.join(bak, "path-*.json"))):
        add("envpath_fix", stamp_t(f), ["прежнее значение PATH (" + ("для тебя" if "-user-" in f else "для всех") + ")"], [f], True)
    for d in sorted(glob.glob(os.path.join(bak, "shortcuts", "*"))):
        names = [n for n in os.listdir(d) if n.lower().endswith(".lnk")] if os.path.isdir(d) else []
        if names:
            add("shortcuts_remove", stamp_t(d + "-000000") if not re.search(r"\d{6}$", d) else stamp_t(d), names, [], False,
                f"Копии ярлыков лежат в {d} — перетащи нужный обратно на рабочий стол или в меню «Пуск».")
    rows.sort(key=lambda r: r["t"], reverse=True)
    return rows


def journal_view():
    with _changes_lock:
        if not os.path.exists(CHANGES_FILE):
            try:
                save_json(CHANGES_FILE, journal_backfill())
            except Exception as e:
                report.record("журнал изменений: прошлые изменения", e)
    rows = load_json(CHANGES_FILE, [])
    return {"items": [{k: v for k, v in r.items() if k not in ("args", "backups", "keys")} for r in rows]}


def journal_undo(cid, run_el):
    """Отменить изменение из журнала. Что и как отменять, сервер берёт из своей записи, а не из запроса окна."""
    with _changes_lock:
        rows = load_json(CHANGES_FILE, [])
    e = next((r for r in rows if r.get("id") == cid), None)
    if not e or not e.get("undo") or e.get("undone") or e.get("superseded"):
        raise RuntimeError("это изменение уже нельзя отменить из журнала")
    kind, mk, scan = UNDO[e["task"]]
    a = e.get("args") or {}
    if kind == "@reg":                              # записи программ: импорт сохранённой копии реестра
        regs = [p for p in e.get("backups", []) if p.lower().endswith(".reg") and os.path.exists(p)]
        if not regs:
            raise RuntimeError("копия записи реестра не найдена")
        res = run_el([{"type": "run", "cmd": ["reg", "import", p], "timeout": 60} for p in regs])
        if not all(x.get("ok") for x in res):
            raise RuntimeError("не всё вернулось — окно UAC отменено или файл повреждён")
        out = {"restored": len(regs)}
    elif kind == "@path":                           # PATH: прежнее значение из резервной копии
        restored = 0
        # возвращаем только удалённые записи — то, что программы добавили в PATH позже, не трогаем
        norm = lambda x: os.path.normcase(os.path.expandvars(x.strip()).rstrip("\\"))
        for p in [p for p in e.get("backups", []) if os.path.basename(p).startswith("path-") and os.path.exists(p)]:
            b = load_json(p, {})
            scope = b.get("scope")
            hive, key = (winreg.HKEY_CURRENT_USER, pcclean.ENV_USER) if scope == "user" else (winreg.HKEY_LOCAL_MACHINE, pcclean.ENV_SYS)
            cur, _typ = pcclean._read_path(hive, key)
            have = {norm(x) for x in cur.split(";") if x.strip()}
            back = [x for x in (b.get("value") or "").split(";") if x.strip() and norm(x) not in have]
            if not back:
                continue
            new = ";".join([x for x in cur.split(";") if x.strip()] + back)
            if scope == "user":
                with winreg.OpenKey(hive, key, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, "Path", 0, winreg.REG_EXPAND_SZ, new)
            else:
                r = run_el([{"type": "reg_set", "root": "HKLM", "key": key, "name": "Path", "kind": "expand_sz", "value": new}])[0]
                if not r.get("ok"):
                    raise RuntimeError(r.get("error") or "окно UAC отменено")
            restored += len(back)
        if not restored and not any(os.path.basename(p).startswith("path-") for p in e.get("backups", [])):
            raise RuntimeError("резервная копия PATH не найдена")
        pcclean._broadcast_env()
        out = {"restored": restored}
    elif kind == "@shortcuts":                      # ярлыки: копии лежат в data\backups\shortcuts\<время>
        bak = (e.get("result") or {}).get("backup") or ""
        mine, admin = [], []
        saved = load_json(os.path.join(bak, pcclean.LNK_MAP), {})      # 2.6: где лежал каждый ярлык (одинаковые имена не путаются)
        for p in a.get("paths", []):
            src = os.path.join(bak, os.path.basename(saved.get(p) or p))
            if os.path.exists(src) and not os.path.exists(p):
                (mine if p.lower().startswith(os.path.expanduser("~").lower()) else admin).append((src, p))
        for src, dst in mine:
            os.makedirs(os.path.dirname(dst), exist_ok=True)       # пустую папку «Пуска» могли удалить
            shutil.copy2(src, dst)
        if admin and not all(x.get("ok") for x in run_el([{"type": "copy", "src": s_, "dst": d} for s_, d in admin])):
            raise RuntimeError("не все ярлыки вернулись — копии целы, попробуй ещё раз")
        out = {"restored": len(mine) + len(admin)}
    else:
        if scan:                                    # сервер сверяет id со своим последним списком — обновим его
            TASKS[scan] = {"name": scan, "status": "done", "result": _task_fn(scan, {})(), "finished": now()}
        out = _task_fn(kind, {**mk(a, e.get("result")), "_prog": lambda s: None, "_cancel": lambda: False})()
    with _changes_lock:
        rows = load_json(CHANGES_FILE, [])
        for r in rows:
            if r.get("id") == cid:
                r["undone"] = now()
        save_json(CHANGES_FILE, rows)
    return {"ok": True, "result": out}


def admin_console(what):
    """Восстановление системных файлов или очистка хранилища компонентов — в видимом окне администратора (UAC)."""
    hint = ("echo. & echo DISM не нашёл исправных файлов, код 0x800f0915 или 0x800f081f. На тестовых сборках Windows Insider так бывает: "
            "у Microsoft нет файлов именно для этой сборки. Ничего не испортилось. Попробуй в ScanHub "
            "«Очистить старые версии компонентов» — или дождись следующей сборки Windows, она заменит хранилище целиком.")
    line = ("echo Восстановление системных файлов: сначала DISM, затем SFC. Не закрывай окно. & "
            "DISM /Online /Cleanup-Image /RestoreHealth & (if errorlevel 1 (" + hint + ")) & "
            "echo. & echo Теперь SFC проверит и починит системные файлы… & sfc /scannow & "
            "echo. & echo Готово. Перезагрузи компьютер.") if what == "sfc_repair" else \
        ("echo Очистка хранилища компонентов: Windows удалит старые версии компонентов, которые уже заменены обновлениями. & "
         "echo Это безопасно и освобождает место; минус — эти обновления нельзя будет удалить. 5–20 минут, не закрывай окно. & echo. & "
         "DISM /Online /Cleanup-Image /StartComponentCleanup & echo. & "
         "echo Перепроверяю хранилище (ещё 5–15 минут)… & DISM /Online /Cleanup-Image /ScanHealth & echo. & "
         "echo Готово. Если выше «Хранилище компонентов подлежит восстановлению» — повреждение в версии, которая ещё используется; "
         "её починит следующая сборка Windows.")
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    "Start-Process cmd.exe -Verb RunAs -ArgumentList ('/k chcp 65001 >nul & ' + $env:SH_LINE)"],
                   env={**os.environ, "SH_LINE": line}, timeout=600, creationflags=NO_WINDOW)


# ---------------------------------------------------------------- «Сделай сам»: действия ИИ-агента
# Агент (или модель по API) вызывает только действия из плана, который человек одобрил кнопкой. Здесь они идут через те же
# задачи, что и кнопки окна: с проверкой «только найденное ScanHub», окном UAC, точкой отката и записью в журнал изменений.

def _wait_task(name, args, timeout=900, raw=False):
    t = start_task(name, args)
    t0 = time.time()
    while t.get("status") == "running" and time.time() - t0 < timeout:
        time.sleep(1)
        t = TASKS.get(name) or t
    if t.get("status") == "error":
        return {"ok": False, "ошибка": t.get("error")}
    if t.get("status") == "running":
        return {"ok": None, "итог": "ещё выполняется — ход видно в окне ScanHub"}
    if raw:
        return {"ok": True, "result": t.get("result")}
    res = json.dumps(t.get("result"), ensure_ascii=False, default=str)
    return {"ok": True, "итог": res[:1500]}


def _task_json(r):
    """Итог задачи для агента — как есть (ok/ошибка внутри результата), а не «ok: True» за сам факт, что задача кончилась."""
    if r.get("ok") is not True:
        return r
    res = r.get("result")
    if isinstance(res, dict):
        if "ok" not in res:
            res["ok"] = bool(res.get("работает", True))
        return res
    return r


def agent_action(action, arg):
    if action == "update_program":
        try:
            start_updates([arg])
        except RuntimeError as e:
            return {"ok": False, "ошибка": str(e)}
        return {"ok": True, "итог": "обновление запущено: ScanHub скачает установщик, проверит его на вирусы и поставит. "
                                    "Ход — «Программы → Обновления программ»."}
    if action == "disable_driver":
        return _wait_task("driver_disable", {"service": arg})
    if action == "quarantine":
        return _wait_task("quarantine", {"files": [{"path": arg, "name": "по решению агента", "engine": "агент"}]})
    if action == "startup_off":
        TASKS["startup"] = {"name": "startup", "status": "done", "result": tweaks.startup_list(), "finished": now()}
        items = TASKS["startup"]["result"].get("items", [])
        it = next((i for i in items if i["name"].lower() == arg.lower()), None) or \
            next((i for i in items if arg.lower() in i["name"].lower()), None)
        if not it:
            return {"ok": False, "ошибка": f"в автозагрузке нет записи «{arg}»"}
        return _wait_task("startup_set", {"id": it["id"], "enable": False})
    if action == "security_on":
        # 2.5: неизвестный id раньше молча «выполнялся» без единой команды, и агент сообщал «включено»
        known = [t["id"] for t in tweaks.SECURITY]
        if arg not in known:
            return {"ok": False, "ошибка": f"защиты «{arg}» нет в списке ScanHub (есть: {', '.join(known)}). "
                                           "Для служб Windows — действие service_start"}
        return _wait_task("security_apply", {"ids": [arg]})
    if action == "install_driver":
        r = _wait_task("driver_install", {"path": arg}, timeout=1200, raw=True)
        return _task_json(r)
    if action == "service_start":
        r = _wait_task("service_set", {"name": arg}, timeout=300, raw=True)
        return _task_json(r)
    if action == "restore_on":
        return _wait_task("restore_enable", {})
    if action == "free_ram":
        return _wait_task("mem_quick", {})
    if action == "sfc":
        admin_console("sfc_repair")
        return {"ok": True, "итог": "открыто окно администратора с восстановлением системных файлов: 10–30 минут, потом перезагрузка. "
                                    "Человеку нужно подтвердить UAC и дождаться конца."}
    if action == "wu_drivers":
        os.startfile("ms-settings:windowsupdate-optionalupdates")
        return {"ok": True, "итог": "открыт Windows Update → необязательные обновления (драйверы) — выбрать и установить там"}
    if action == "junk_clean":
        # только категории, которые есть в списке очистки и в которых сейчас что-то есть (как кнопка «Очистить»)
        found = {c["id"]: c for c in (_last("junk_scan") or pcclean.junk_scan()).get("categories", [])}
        ids = [i.strip() for i in arg.split(",") if i.strip() in found and found[i.strip()].get("size_all")]
        if not ids:
            return {"ok": False, "ошибка": f"нет таких категорий мусора с файлами: {arg}"}
        return _wait_task("junk_clean", {"ids": ids})
    return {"ok": False, "ошибка": "неизвестное действие"}


# 2.2: проверки, которые агент запускает сам по просьбе человека — только чтение, ничего не меняют
AGENT_CHECKS = {"hunter": ("task", "hunter", {"mode": "quick"}), "hunter_deep": ("task", "hunter", {"mode": "deep"}),
                "miners": ("job", "minersearch", "scanonly"), "quick_scan": ("job", "defender", "quick"),
                "junk": ("task", "junk_scan"), "startup": ("task", "startup"), "health": ("task", "health"), "hardware": ("task", "hwcheck")}
_AGENT_RUNS = {}                 # вид проверки → id запущенного сканера: повторный вызов ждёт ту же, а не запускает вторую


def agent_check(kind, wait=240):
    spec = AGENT_CHECKS.get(kind)
    if not spec:
        return {"ошибка": "неизвестная проверка"}
    t0 = time.time()
    if spec[0] == "task":
        t = TASKS.get(spec[1])
        if not (t and t.get("status") == "running"):
            t = start_task(spec[1], dict(spec[2]) if len(spec) > 2 else {})
        while t.get("status") == "running" and time.time() - t0 < wait:
            time.sleep(1)
            t = TASKS.get(spec[1]) or t
        if t.get("status") == "running":
            return {"идёт": True, "итог": "проверка ещё идёт — вызови run_check с тем же kind ещё раз через минуту, ход виден в окне ScanHub"}
        if t.get("status") == "error":
            return {"ошибка": t.get("error")}
        res = t.get("result")
        if spec[1] == "hunter":             # находки — понятным текстом, без служебных полей
            import hunter
            res = {"итог": res.get("label"), "вердикт": res.get("verdict"), "секунд": res.get("took"),
                   "находки": [hunter.explain(f) for f in res.get("findings", [])[:20]],
                   "не_проверено": (res.get("stats") or {}).get("not_checked") or [],
                   "где_исправить": "«Защита от вирусов → Охотник за майнерами»: у каждой находки кнопки (остановить, отключить автозапуск, "
                                    "в карантин) — всё отменяется в «Что изменил ScanHub»"}
        if spec[1] == "junk_scan":          # для очистки нужны id категорий — отдаём коротко и понятно
            res = {"категории": [{"id": c["id"], "что": c.get("label"), "размер": f"{c.get('size', 0) / 2 ** 20:,.0f} МБ".replace(",", " "),
                                  "безопасно": c.get("safe"), "нужны_права_администратора": bool(c.get("admin"))}
                                 for c in sorted(res.get("categories", []), key=lambda c: -c.get("size", 0)) if c.get("size_all")],
                   "корзина": res.get("recycle"), "свободно_на_C": f"{res.get('c_free', 0) / 2 ** 30:.1f} ГБ"}
        return {"готово": True, "итог": json.loads(json.dumps(res, ensure_ascii=False, default=str))}
    _, tid, mode = spec
    jid = _AGENT_RUNS.get(kind)
    job = jobs.get(jid) if jid else None
    if not (job and job["status"] == "running"):
        # 2.5: вышла новая версия сканера — сначала обновить (иначе MinerSearch сам спрашивал «обновиться?» своим окном)
        ts = tool_state(state(), tid)
        if ts.get("installed") and ts.get("latest") and ts["installed"] != ts["latest"]:
            try:
                _install_wait(tid)
            except Exception as e:
                report.record(f"агент: обновление {tid}", e)
        try:
            job = start_job(tid, mode, None)
        except (RuntimeError, StopIteration) as e:
            return {"ошибка": f"{e} — нажми «Подготовить ScanHub» на главной или поставь сканер в разделе «Сканеры»"}
        _AGENT_RUNS[kind] = job["id"]
    while job["status"] == "running" and time.time() - t0 < wait:
        time.sleep(1)
    if job["status"] == "running":
        return {"идёт": True, "итог": f"{job['tool_name']} ещё проверяет — вызови run_check с тем же kind ещё раз через минуту"}
    lines = [l for l in job.get("lines") or [] if str(l).strip()]
    out = {"готово": True, "сканер": job["tool_name"], "вердикт": job.get("verdict"), "код_выхода": job.get("code"), "конец_журнала": lines[-40:]}
    if kind == "miners":            # MinerSearch пишет итог в свой отчёт — разбираем так же, как глубокая проверка
        try:
            started = datetime.fromisoformat(job["started"]).timestamp() if isinstance(job.get("started"), str) else t0
            logs = sorted((p for p in glob.glob(os.path.join(deepscan.MS_LOGS, "MinerSearch_*.log")) if os.path.getmtime(p) >= started - 5),
                          key=os.path.getmtime)
            r = None
            if logs:
                raw = open(logs[-1], "rb").read()
                r = deepscan.parse_minersearch(raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace"))
            if not r or (not r["complete"] and not r["threats"]):
                # 2.5.1: пустой отчёт — проверки НЕ было; нельзя говорить человеку «чисто»
                out.update(готово=False, ошибка=deepscan.minersearch_why_not(job.get("lines")),
                           важно="проверка майнеров НЕ состоялась — не говори, что компьютер чист; объясни причину и предложи запустить снова")
            else:
                out.update(угрозы=r["threats"][:15], предупреждения=r["warn"][:10],
                           мелкие_пометки_не_угрозы={k: len(v) for k, v in r["minor"].items()}, отчёт=logs[-1])
                out.pop("конец_журнала", None)
        except (OSError, ValueError) as e:
            out["отчёт"] = f"не прочитал отчёт MinerSearch: {e}"
    return out


def start_task(name, args):
    if not system:
        raise RuntimeError("нужен пакет psutil: pip install psutil")
    t = TASKS.get(name)
    if t and t["status"] == "running":
        return t
    t = TASKS[name] = {"name": name, "status": "running", "started": now(), "result": t["result"] if t else None,
                       "error": None, "progress": None, "args": {k: v for k, v in args.items() if not k.startswith("_")}}
    args = {**args, "_prog": lambda s: t.__setitem__("progress", s), "_cancel": lambda: bool(t.get("cancel"))}
    try:
        fn = _task_fn(name, args)
    except KeyError:
        TASKS.pop(name, None)
        raise RuntimeError(f"неизвестная задача {name}")
    except Exception as e:                      # отказ проверки аргументов — задача не начинается
        t.update(status="error", error=str(e), finished=now())
        return t

    def work():
        try:
            t["result"] = fn()
            t["status"] = "done"
            try:
                journal_record(name, t["args"], t["result"], t["started"])
            except Exception as e:
                report.record("журнал изменений", e)
        except PermissionError as e:
            t["error"] = str(e) if "UAC" in str(e) else f"нет доступа: {e}"
            t["status"] = "error"
        except Exception as e:
            t["error"] = str(e)
            t["status"] = "error"
            if not isinstance(e, RuntimeError):            # RuntimeError — понятные сообщения для человека, остальное — ошибки кода
                report.record(f"задача {name}", e)
        t["progress"] = None
        t["finished"] = now()
    threading.Thread(target=work, daemon=True).start()
    return t


def start_deep(skip=None):
    """Глубокая проверка всеми сканерами по очереди. skip — {id шага: почему пропущен}."""
    running = next((j for j in list(jobs.values()) if j["tool"] == "deep" and j["status"] == "running"), None)
    if running:
        return running
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "tool": "deep", "tool_name": "Глубокая проверка", "mode": "deep", "mode_label": "все сканеры",
           "target": None, "cmd": ["ScanHub", "глубокая проверка"], "started": now(), "finished": None,
           "status": "running", "code": None, "verdict": None, "lines": [], "steps": [], "batch": None, "gui": False,
           "log": os.path.join(LOGS, f"{jid}.log")}
    jobs[jid] = job
    ctx = {"manifest": manifest, "state": state, "exe_path": exe_path, "config": config,
           "metrics": metrics.METRICS if metrics else None, "skip": skip, "install": _install_wait}

    def work():
        try:
            code, v = deepscan.DeepScan(job, ctx).run()
        except Exception as e:
            job["lines"].append(f"[ScanHub] ошибка: {e}")
            code, v = 3, ["error", "Ошибка"]
        job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
        finish_job(job)
    threading.Thread(target=work, daemon=True).start()
    return job


ULTRA_FILE = os.path.join(DATA, "ultra.json")


def _task_wait(name, args):
    t = start_task(name, args)
    while t["status"] == "running":
        time.sleep(1)
    return t


def _job_wait(tid, mode):
    job = start_job(tid, mode, None)
    job["parent"] = "ultra"          # окно не показывает отдельные уведомления о шагах ультра проверки
    return job


def _deep_wait(skip):
    job = start_deep(skip)
    job["parent"] = "ultra"
    return job


# «Подготовить ScanHub»: всё, без чего проверка файла и глубокая проверка неполные. Один раз, ~1 ГБ.
PREPARE = [("clamav", "антивирус ClamAV"), ("atomscan", "ИИ-сканер Atomdrift"), ("hollowshunter", "проверку процессов HollowsHunter"),
           ("die", "разбор файлов Detect It Easy"), ("rootcerts", "Sigcheck для проверки сертификатов"), ("minersearch", "поиск майнеров MinerSearch")]
# списки угроз, которые проверки качают сами при первом запуске, — подготовка берёт их заранее
PREPARE_INTEL = [("update_loldrivers", "база уязвимых драйверов (LOLDrivers)"), ("update_fmhy", "списки опасных сайтов (FMHY)"),
                 ("update_malext", "база вредоносных расширений браузеров")]


def prepare(prog=lambda s: None, cancel=lambda: False, trails=False):
    """Поставить недостающие рекомендуемые сканеры и скачать их базы. Уже готовое пропускается — можно нажимать повторно.
    trails — человек согласился с лицензией баз Maltrail (мастер первого запуска): скачать и их."""
    done, errors = [], []
    step, total = [0], len(PREPARE) + 5
    _prog = prog

    def prog(text):                                     # «37% · …» — окно рисует полосу и сколько осталось
        sub = re.search(r"(\d{1,3})%", str(text))
        frac = (step[0] + (int(sub.group(1)) / 100 if sub else 0)) / total
        _prog(f"{min(99, int(frac * 100))}% · {text}")

    def wait_job(job, label):
        while job["status"] == "running":
            if cancel():
                stop_job(job["id"])
            last = next((l for l in reversed(job["lines"]) if l.strip()), "")
            prog(f"{label}: {job.get('progress') or last.strip()[:80]}")
            time.sleep(1)
        return job.get("verdict") or ["error", "ошибка"]

    for tid, label in PREPARE:
        step[0] += 1 if tid != PREPARE[0][0] else 0
        if cancel():
            break
        m = manifest(tid)
        if exe_path(m, tool_state(state(), tid)):
            continue
        prog(f"ставлю {label}…")
        install_async(tid)
        while tid in busy:
            prog(f"{label}: {busy[tid]}")
            time.sleep(1)
        ts = tool_state(state(), tid)
        if exe_path(m, ts):
            done.append(label)
        else:
            errors.append(f"{label}: {ts.get('blocked') or ts.get('error') or 'не установилось'}")
    # базы ClamAV
    step[0] = len(PREPARE)
    cm, cts = manifest("clamav"), tool_state(state(), "clamav")
    if not cancel() and exe_path(cm, cts) and not glob.glob(os.path.join(cts.get("path") or "", cm["needs_data"]["glob"])):
        v = wait_job(start_job("clamav", "update", None), "базы ClamAV (~250 МБ)")
        (done if v[0] != "error" else errors).append("базы ClamAV" if v[0] != "error" else f"базы ClamAV: {v[1]}")
    # правила YARA
    step[0] += 1
    if not cancel() and not yarascan.installed():
        v = wait_job(start_job("yara", "update", None), "правила YARA")
        (done if v[0] != "error" else errors).append("правила YARA" if v[0] != "error" else f"правила YARA: {v[1]}")
    # эмулятор Полигона
    step[0] += 1
    if not cancel() and not polygon.why_not() and not polygon.installed():
        v = wait_job(start_job("polygon", "update", None), "эмулятор Mirage (~8 МБ)")
        if not cancel():
            (done if v[0] == "clean" else errors).append("эмулятор Mirage" if v[0] == "clean" else f"эмулятор Mirage: {v[1]}")
    # правила Atomdrift: скачать сейчас и разобрать заранее, чтобы первая проверка не ждала 1–3 минуты
    step[0] += 1
    ats = tool_state(state(), "atomscan")
    aexe = exe_path(manifest("atomscan"), ats)
    if not cancel() and aexe:
        try:
            prog("правила Atomdrift (~170 МБ)…")
            atomtraits.update(lambda s: prog(f"правила Atomdrift: {str(s).strip()[:80]}"), aexe)
            atomtraits.warm(aexe)
            done.append("правила Atomdrift")
        except Exception as e:
            errors.append(f"правила Atomdrift: {e}")
    # списки угроз и базы опасных адресов (Maltrail — только с согласия: лицензия разрешает их для своего компьютера)
    step[0] += 1
    try:
        import intel
        if trails:
            intel._save_meta("trails_accepted", datetime.now().isoformat(timespec="seconds"))
        jobs_i = list(PREPARE_INTEL) + ([("ensure_trails", "базы опасных адресов (Maltrail, ~12 МБ)")] if intel.trails_accepted() else [])
        for i, (fn, label) in enumerate(jobs_i):
            if cancel():
                break
            part = fn.replace("update_", "").replace("ensure_", "")
            if fn != "ensure_trails" and intel._fresh(part, 7 * 24 if part == "loldrivers" else 24):
                continue                                   # уже свежие — второй раз не качаем
            prog(f"{label}… ({i + 1} из {len(jobs_i)})")
            try:
                r = getattr(intel, fn)(lambda s: None)
                if r is False:
                    raise RuntimeError("не скачалось")
                done.append(label)
            except Exception as e:
                errors.append(f"{label}: {e}")
    except Exception as e:
        errors.append(f"списки угроз: {e}")
    return {"done": done, "errors": errors, "stopped": cancel()}


def _install_wait(tid):
    install_async(tid)
    while tid in busy:
        time.sleep(1)
    m = manifest(tid)
    return bool(exe_path(m, tool_state(state(), tid)))


def _set_task(name, result):
    TASKS[name] = {"name": name, "status": "done", "started": now(), "finished": now(), "result": result,
                   "error": None, "progress": None, "args": {}}


def _drop_tasks(names):
    for n in names:
        if TASKS.get(n, {}).get("status") != "running":
            TASKS.pop(n, None)


def _notify(title, text):
    if system:
        threading.Thread(target=system.toast, args=("ScanHub: " + title, text), daemon=True).start()


def _winget_upgrade():
    subprocess.Popen(["cmd", "/k", "winget", "upgrade", "--all"], creationflags=subprocess.CREATE_NEW_CONSOLE)


UPDATERS = {}         # id задачи -> updates.Updater (для «Пропустить» и «Остановить»)


def start_updates(ids=None, force=()):
    """Безопасное обновление программ: скачать → проверить → тихо поставить. ids=None — все устаревшие."""
    import updates
    running = next((j for j in list(jobs.values()) if j["tool"] == "updates" and j["status"] == "running"), None)
    if running:
        return running
    known = (_last("winget") or {}).get("apps")
    if known is None:
        known = system.winget_upgrades() or []
        _set_task("winget", {"apps": known})
    want = set(ids) if ids is not None else {a["id"] for a in known if not a.get("ignored")}
    apps = [a for a in known if a["id"] in want and not a.get("ghost")]   # только то, что winget сам показал устаревшим; удалённые — не ставим
    if not apps:
        raise RuntimeError("нечего обновлять — обнови список программ и выбери снова")
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "tool": "updates", "tool_name": "Обновление программ", "mode": "updates", "mode_label": f"программ: {len(apps)}",
           "target": None, "cmd": ["ScanHub", "обновление программ"], "started": now(), "finished": None, "status": "running",
           "code": None, "verdict": None, "lines": [], "batch": None, "gui": False, "log": os.path.join(LOGS, f"{jid}.log"), "progress": None}
    jobs[jid] = job
    u = UPDATERS[jid] = updates.Updater(job, apps, {"config": config, "notify": _notify}, force)

    def work():
        try:
            code, v = u.run()
        except Exception as e:
            job["lines"].append(f"[ScanHub] ошибка: {e}")
            code, v = 3, ["error", "Ошибка"]
        job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now(), progress=None)
        finish_job(job)
        UPDATERS.pop(jid, None)
        _drop_tasks(["winget"])                              # список устаревших программ пересчитается
        _notify("Обновление программ", v[1])
    threading.Thread(target=work, daemon=True).start()
    return job


def _alive_files(view):
    """Найденные файлы, которых уже нет на месте (убраны в карантин или удалены), из итогов убираем — иначе после
    перезагрузки окна кнопка «В карантин» появлялась снова. Пометка files_done — «файлы обезврежены»."""
    def fix(item):
        if item.get("files"):
            left = [f for f in item["files"] if os.path.isfile(f.get("path", ""))]
            if len(left) != len(item["files"]):
                item["files"] = left
                if not left:
                    item["files_done"] = True
    for i in view.get("todo") or []:
        fix(i)
    for s in view.get("steps") or []:
        for i in s.get("items") or []:
            fix(i)
        fix(s)
    if view.get("found"):
        view["found"] = [f for f in view["found"] if os.path.isfile(f.get("path", ""))]
    return view


def ultra_view(job):
    return {k: v for k, v in job.items() if k not in ("lines", "log", "cmd")}


def start_ultra(sel):
    """Ультра проверка: все проверки приложения подряд по выбранным пунктам."""
    if not ultra:
        raise RuntimeError("нужен пакет psutil: pip install psutil")
    running = next((j for j in list(jobs.values()) if j["tool"] == "ultra" and j["status"] == "running"), None)
    if running:
        return running
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "tool": "ultra", "tool_name": "Ультра проверка", "mode": "ultra", "mode_label": "все проверки",
           "target": None, "cmd": ["ScanHub", "ультра проверка"], "started": now(), "finished": None,
           "status": "running", "code": None, "verdict": None, "lines": [], "steps": [], "batch": None, "gui": False,
           "log": os.path.join(LOGS, f"{jid}.log")}
    jobs[jid] = job
    ctx = {"task": _task_wait, "job": _job_wait, "deep": _deep_wait, "install": _install_wait, "tools": tools_view,
           "set_task": _set_task, "drop_tasks": _drop_tasks, "notify": _notify, "stop_job": stop_job,
           "metrics": lambda: metrics.METRICS.snapshot() if metrics else None,
           "save": lambda: save_json(ULTRA_FILE, ultra_view(job))}

    def work():
        u = ultra.Ultra(job, ctx, sel)
        try:
            _ultra_work(u)
        finally:
            if u.broker:
                deepscan.broker_stop()          # права администратора — только на время проверки (и обновления в её конце)

    def _ultra_work(u):
        try:
            code, v = u.run()
        except Exception as e:
            job["lines"].append(f"[ScanHub] ошибка: {e}")
            code, v = 3, ["error", "Ошибка"]
        job["mode_label"] = f"шагов: {len(job['steps'])}"
        job.update(code=code, verdict=v, status="stopped" if job.get("stop") else "done", finished=now())
        save_json(ULTRA_FILE, ultra_view(job))
        try:
            ultra_report.archive(ultra_view(job))           # для «что изменилось с прошлой проверки»
        except Exception as e:
            report.record("архив ультра проверки", e)
        finish_job(job)
        _notify(v[1], "Итоги и что стоит сделать — в разделе «Ультра проверка».")
        if "winget_upgrade" in u.after and not job.get("stop"):
            try:                                             # скачать → проверить на вирусы → тихо поставить
                uj = start_updates(None)
                while u.broker and uj.get("status") == "running":   # помощник нужен до конца обновления «для всех»
                    time.sleep(2)
            except Exception as e:
                job["lines"].append(f"[ScanHub] обновление программ не началось: {e}")
    threading.Thread(target=work, daemon=True).start()
    return job


# ---------------------------------------------------------------- HTTP

def _sessions():
    """Процесс → сеанс Windows. Через список WTS: спрашивать сам чужой процесс без прав администратора Windows не даёт."""
    class Info(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_ulong), ("pid", ctypes.c_ulong), ("name", ctypes.c_wchar_p), ("user", ctypes.c_void_p)]
    wts, rows, n = ctypes.WinDLL("wtsapi32"), ctypes.POINTER(Info)(), ctypes.c_ulong()
    if not wts.WTSEnumerateProcessesW(None, 0, 1, ctypes.byref(rows), ctypes.byref(n)):
        return {}
    try:
        return {rows[i].pid: rows[i].sid for i in range(n.value)}
    finally:
        wts.WTSFreeMemory(rows)


def _other_session(port):
    """Подключение пришло из сеанса другого пользователя Windows? Не удалось узнать — считаем своим, чтобы не сломать обычный запуск."""
    try:
        import psutil
        pid = next((c.pid for c in psutil.net_connections("tcp") if c.pid and c.laddr and c.laddr.port == port and c.raddr and c.raddr.port == PORT), None)
        ids = _sessions() if pid else {}
        theirs, ours = ids.get(pid), ids.get(os.getpid())
        return theirs is not None and ours is not None and theirs != ours
    except Exception:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if ctype.startswith("text/html"):
            # окно грузит только свои файлы и обращается только к своему серверу: чужой скрипт или картинку-«маячок» вставить нельзя
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
                             "frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def guard(self):
        # защита от DNS-rebinding и запросов с чужих сайтов
        if self.headers.get("Host") not in (f"{HOST}:{PORT}", f"localhost:{PORT}"):
            self.send(403, {"error": "bad host"})
            return False
        # путь только вида «/api/…»: «//api/…» и «http://…» разбираются по-разному и могли бы обойти проверку ключа ниже
        if not self.path.startswith("/") or self.path.startswith("//") or "\\" in self.path:
            self.send(400, {"error": "bad path"})
            return False
        origin = self.headers.get("Origin")
        if (origin and origin not in (f"http://{HOST}:{PORT}", f"http://localhost:{PORT}")) or \
                (self.headers.get("Sec-Fetch-Site") == "cross-site" and self.path.startswith("/api/")):
            self.send(403, {"error": "bad origin"})
            return False
        if self.path.startswith("/api/agent/"):
            return True                                # ключ ответа агента проверяется в самом обработчике
        if self.path.startswith("/api/") and self.path not in ("/api/hello", "/api/version") \
                and not hmac.compare_digest(self.headers.get("X-Token") or "", TOKEN):
            self.send(403, {"error": "bad token"})
            return False
        return True

    def do_GET(self):
        try:
            return self._get()
        except (ConnectionError, BrokenPipeError):
            pass
        except Exception as e:
            report.record(f"GET {urllib.parse.urlparse(self.path).path}", e)
            try:
                self.send(500, {"error": f"ошибка ScanHub: {e}"})
            except Exception:
                pass

    def _get(self):
        global last_ping
        if not self.guard():
            return
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path in ("/", "/index.html"):
            if _other_session(self.client_address[1]):      # в странице лежит ключ: другому вошедшему пользователю этого ПК её не отдаём
                return self.send(403, {"error": "ScanHub открыт другим пользователем этого компьютера"})
            WIN_SEEN[0] = time.time()                 # окно открылось (для запасного пути через Edge)
            # язык окна по умолчанию — сохранённый в настройках, а если его не выбирали — язык Windows
            html = open(UI_FILE, encoding="utf-8").read().replace("__TOKEN__", TOKEN).replace("__VERSION__", VERSION) \
                .replace("__LANG__", config().get("lang") if config().get("lang") in ("ru", "en") else windows_lang())
            return self.send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        if u.path in STATIC:
            data = open(os.path.join(ROOT, "ui", u.path.lstrip("/")), "rb").read()
            return self.send(200, data, STATIC[u.path])
        if u.path == "/api/hello":
            # window — открыто ли окно (опрашивает сервер последние 20 с); нужно запуску из меню «Проверить в ScanHub»
            return self.send(200, {"app": "scanhub", "version": VERSION, "window": time.time() - last_ping < 20})
        if u.path == "/api/ai/config":
            return self.send(200, assistant.cfg_view(config()))
        if u.path == "/api/setup":
            # мастер первого запуска: пройден ли, согласие на базы Maltrail, какие ключи уже есть
            import intel
            c = config()
            return self.send(200, {"done": bool(c.get("setup_done")), "trails": intel.trails_accepted(),
                                   "keys": {k: bool(c.get(k)) for k in ("virustotal_key", "filescan_key", "metadefender_key", "hybrid_key", "bazaar_key")}})
        if u.path == "/api/fps":
            import fps
            fps.S.setdefault("minimal", bool(config().get("fps_minimal", True)))
            fps.S.setdefault("corner", str(config().get("fps_corner") or "tl")[:2])
            return self.send(200, fps.view())
        if u.path == "/api/usage":
            return self.send(200, {"on": config().get("usage_ping")})
        if u.path == "/api/procwho/job":
            import procwho
            j = procwho.view(q.get("id"), assistant)
            return self.send(200, j) if j else self.send(404, {"error": "нет такой проверки"})
        if u.path == "/api/ai/job":
            j = assistant.view(q.get("id"))
            return self.send(200, j) if j else self.send(404, {"error": "нет такого запроса"})
        if u.path == "/api/ai/chats":                # 2.4: история чатов агента (только на этом ПК)
            return self.send(200, {"chats": chats.listing(q.get("q", ""))})
        if u.path == "/api/ai/chat":
            try:
                return self.send(200, chats.get(q.get("id")))
            except ValueError as e:
                return self.send(404, {"error": str(e)})
        if u.path == "/api/ai/memory":
            return self.send(200, {"memory": chats.memory(), "on": config().get("ai_memory", True)})
        if u.path == "/api/version":
            return self.send(200, {"ui": ui_version()})
        if u.path == "/api/pending":                 # файл из меню «Проверить в ScanHub»
            last_ping = time.time()
            return self.send(200, take_pending())
        if u.path == "/api/self_update":
            return self.send(200, self_update(q.get("force") == "1"))
        if u.path == "/api/errors":                  # сколько ошибок ScanHub записано с запуска (окно предлагает отчёт)
            return self.send(200, dict(report.NEW))
        if u.path == "/api/errors/pending":          # 2.5: неотправленные автору ошибки — карточка на «Главной»
            return self.send(200, {**report.pending(), "auto": bool(config().get("errors_auto"))})
        last_ping = time.time()
        if WATCHER:
            WATCHER.keep_alive()
        if u.path == "/api/tools":
            return self.send(200, {"tools": tools_view(), "last_check": state().get("last_check")})
        if u.path == "/api/job":
            recall([q.get("id")])
            j = jobs.get(q.get("id"))
            if not j:
                return self.send(404, {"error": "нет задачи"})
            since = int(q.get("since", 0))
            view = _alive_files(json.loads(json.dumps({k: v for k, v in {**j, "live": dict(j.get("live") or {})}.items() if k not in ("lines", "files", "portrait")}, default=str)))
            if j["status"] == "running":
                view["left"] = live.left(j)
            return self.send(200, {**view, "lines": j["lines"][since:], "total": len(j["lines"])})
        if u.path == "/api/portrait":                      # из чего состоит проверяемый файл: рисунок в живом окне сканера
            j = jobs.get(q.get("id"))
            if not j or not j.get("target") or not os.path.isfile(j["target"]):
                return self.send(404, {"error": "нет файла"})
            try:
                if "portrait" not in j:
                    j["portrait"] = live.portrait(j["target"])
                return self.send(200, {"cells": j["portrait"], "cols": live.COLS})
            except OSError as e:
                return self.send(404, {"error": str(e)[:100]})
        if u.path == "/api/sandbox_shot":                  # что сейчас на экране Песочницы: картинка для живого окна
            b = sandbox.shot(q.get("run", ""))
            return self.send(200, {"jpg": base64.b64encode(b).decode()} if b else {})
        if u.path == "/api/jobs":
            return self.send(200, {"jobs": [{k: v for k, v in {**j, "live": dict(j.get("live") or {})}.items() if k not in ("lines", "files", "portrait")}
                                            for j in list(jobs.values()) if j["status"] == "running"]})
        if u.path == "/api/metrics":
            if not metrics:
                return self.send(500, {"error": "нужен пакет psutil: pip install psutil"})
            return self.send(200, metrics.METRICS.snapshot())
        if u.path == "/api/task":
            t = TASKS.get(q.get("name"))
            if not t and q.get("name") == "diag":          # последний разбор сбоев хранится на диске
                cached = load_json(os.path.join(DATA, "diag.json"), None)
                if cached:
                    if any("about" not in x for k in ("crashes", "hangs", "leaks") for x in cached.get(k) or []):    # разбор старой версии — дописываем
                        try:
                            import appinfo
                            save_json(os.path.join(DATA, "diag.json"), appinfo.annotate(cached))
                        except Exception as e:
                            report.record("appinfo", e)
                    t = {"name": "diag", "status": "done", "result": cached, "finished": cached.get("collected"), "error": None}
            return self.send(200, t or {"status": "none"})
        if u.path == "/api/ultra":
            j = next((j for j in list(jobs.values()) if j["tool"] == "ultra" and j["status"] == "running"), None)
            saved = None if j else load_json(ULTRA_FILE, None)
            if saved and saved.get("status") == "running":      # ScanHub закрыли посреди проверки — показываем, что успели
                saved.update(status="stopped", verdict=["error", "Прервана: ScanHub закрыли или перезапустили посреди проверки"])
                for st in saved.get("steps", []):
                    if st["status"] in ("running", "pending"):
                        st.update(status="skipped", verdict="skipped", label="не выполнено", progress=None)
            view = _alive_files(json.loads(json.dumps(ultra_view(j) if j else saved))) if (j or saved) else None
            if j:                                    # последние строки журнала — «Что сейчас происходит» на экране проверки
                deep = next((jobs.get(s.get("job")) for s in j["steps"] if s["id"] == "deep" and s["status"] == "running"), None)
                view["tail"] = (deep or j)["lines"][-40:]
                view["tail_of"] = "глубокая проверка" if deep else "ультра проверка"
                view["live"] = _live_activity(deep or j)
            if view and not j:
                try:
                    view["compare"] = ultra_report.compare(view)
                except Exception as e:
                    report.record("ультра: сравнение с прошлой проверкой", e)
            return self.send(200, {"plan": ultra.PLAN if ultra else [], "job": view})
        if u.path == "/api/alerts":
            if not WATCHER:
                return self.send(200, {"items": [], "on": False, "rules": []})
            return self.send(200, WATCHER.view(int(q.get("since", 0) or 0)))
        if u.path == "/api/disk":
            try:
                return self.send(200, pcclean.children_of(q.get("path", "")))
            except Exception as e:
                return self.send(400, {"error": str(e)})
        if u.path == "/api/self_update/progress":
            return self.send(200, dict(UPD_PROG))
        if u.path == "/api/replies":
            return self.send(200, report.replies_view())
        if u.path == "/api/history":
            return self.send(200, {"history": renamed(load_json(HISTORY_FILE, []))})
        if u.path == "/api/config":
            c = config()   # сами ключи наружу не отдаём
            return self.send(200, {"virustotal_key": bool(c["virustotal_key"]), "filescan_key": bool(c["filescan_key"]),
                                   "metadefender_key": bool(c["metadefender_key"]), "hybrid_key": bool(c["hybrid_key"]), "bazaar_key": bool(c["bazaar_key"]),
                                   "github_token": bool(c["github_token"]), "alerts_on": bool(c.get("alerts_on", True)),
                                   "check_every_hours": c["check_every_hours"], "vt_files": c["vt_files"], "fs_files": c["fs_files"],
                                   "smart_mb": c["smart_mb"], "folder_full": bool(c["folder_full"]), "send_missing": bool(c["send_missing"]), "sandbox_auto": bool(c["sandbox_auto"]), "sandbox_volume": sandbox_volume(), "ctx_menu": ctxmenu_on(), "errors_auto": bool(c.get("errors_auto"))})
        if u.path == "/api/log":
            h = next((x for x in load_json(HISTORY_FILE, []) if x["id"] == q.get("id")), None)
            if not h or not os.path.exists(h["log"]):
                return self.send(404, {"error": "лог не найден"})
            return self.send(200, {"text": open(h["log"], encoding="utf-8", errors="replace").read()})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        global last_ping
        if not self.guard():
            return
        last_ping = time.time()
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0:                                      # отрицательная длина = read(-1) читал бы до конца соединения
            return self.send(400, {"error": "неверная длина запроса"})
        u = urllib.parse.urlparse(self.path)
        if u.path == "/api/drop/upload":            # содержимое перетащенного файла — пишется на диск кусками, не в память
            q = dict(urllib.parse.parse_qsl(u.query))
            try:
                return self.send(200, {"path": drop_upload(q.get("id"), q.get("name"), n, self.rfile)})
            except Exception as e:
                self.close_connection = True
                return self.send(500, {"error": str(e)})
        if n > (3 if u.path.startswith("/api/report/") else 2) * 2 ** 20:   # окну хватает килобайтов (отчёту со снимками — до 3 МБ)
            return self.send(413, {"error": "слишком большой запрос"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self.send(400, {"error": "неверный JSON"})
        p = urllib.parse.urlparse(self.path).path
        try:
            if p == "/api/clientlog":
                # ошибки окна (JavaScript) — в общий журнал ошибок ScanHub
                global CLIENT_ERRS
                CLIENT_ERRS += 1
                if CLIENT_ERRS <= 200:
                    report.record(f"окно: {str(body.get('src') or '')[:120]}:{body.get('line') or ''}",
                                  str(body.get("msg") or "")[:800], str(body.get("stack") or "")[:1500])
                return self.send(200, {"ok": True})
            if p == "/api/ultra/pdf":
                import intel
                out = ultra_report.make_pdf(load_json(ULTRA_FILE, None), VERSION, config(), EDGE, (intel.download_folders() or [DATA])[0])
                subprocess.Popen(["explorer", "/select,", out])
                return self.send(200, {"path": out})
            if p == "/api/self_update/apply":
                try:
                    if body.get("async"):                     # новое окно: обновление в фоне, ход — через /api/self_update/progress
                        return self.send(200, self_update_start())
                    return self.send(200, self_update_apply())
                except Exception as e:
                    return self.send(400, {"error": str(e)})
            if p == "/api/uninstall_self":
                if body.get("preview"):
                    return self.send(200, self_traces())
                return self.send(200, uninstall_self(bool(body.get("folder"))))
            if p == "/api/ctxmenu":
                on = ctxmenu_set(bool(body.get("enable")))
                with lock:                        # выбор человека запоминаем: при следующем запуске не включаем заново
                    c = load_json(CONFIG_FILE, {})
                    c["ctx_menu_set"] = True
                    save_json(CONFIG_FILE, c)
                return self.send(200, {"on": on})
            if p == "/api/report/preview":
                r = report.build(body, VERSION, config())
                return self.send(200, {"text": report.preview_text(r), "ready": bool(config().get("report_url") or report.REPORT_URL),
                                       "log": report.log_info()})
            if p == "/api/replies":
                if body.get("action") == "check":
                    try:
                        report.check_replies(config())
                    except Exception as e:
                        return self.send(200, {**report.replies_view(), "error": f"не получилось проверить: {e}"})
                if body.get("action") == "read":
                    return self.send(200, report.replies_read())
                return self.send(200, report.replies_view())
            if p == "/api/errors/report":
                # 2.5: свои ошибки — автору: preview (что уйдёт) / send / later («Не сейчас») / auto (галочка «отправлять сами»)
                act = body.get("action")
                keys = [str(k) for k in body.get("keys") or []] or None
                if act == "preview":
                    rep, _ = report.errors_report(VERSION, config(), keys)
                    return self.send(200, {"text": report.preview_text(rep) if rep else ""})
                if act == "later":
                    report.snooze()
                    return self.send(200, {"ok": True})
                if act == "auto":
                    _cfg_update({"errors_auto": bool(body.get("on"))})
                    return self.send(200, {"ok": True, "auto": bool(body.get("on"))})
                try:
                    return self.send(200, report.send_errors(VERSION, config(), keys))
                except Exception as e:
                    report.record("отправка в поддержку", e)
                    raise
            if p == "/api/report/send":
                try:
                    report.send(report.build(body, VERSION, config()), config())
                except Exception as e:
                    # 2.5: у подруги отчёт «не отправился», а в errors.log пусто — теперь причина видна в журнале
                    if "хотя бы пару слов" not in str(e):
                        report.record("отправка в поддержку", e)
                    raise
                return self.send(200, {"ok": True})
            if p == "/api/fps":
                # счётчик FPS для игр: PresentMon с правами администратора + окошко поверх игры
                import fps
                if body.get("action") == "stop":
                    return self.send(200, fps.stop())
                if body.get("action") == "style":
                    fps.S["minimal"] = bool(body.get("minimal", True))
                    _cfg_update({"fps_minimal": fps.S["minimal"]})
                    return self.send(200, fps.view())
                if body.get("action") == "corner":
                    fps.S["corner"] = str(body.get("corner") or "tl")[:2]
                    _cfg_update({"fps_corner": fps.S["corner"]})
                    return self.send(200, fps.view())
                m = manifest("presentmon")
                exe = exe_path(m, tool_state(state(), "presentmon"))
                if not exe and not _install_wait("presentmon"):
                    ts = tool_state(state(), "presentmon")
                    return self.send(400, {"error": "не получилось скачать счётчик FPS: " + str(ts.get("blocked") or ts.get("error") or "нет связи")})
                exe = exe or exe_path(m, tool_state(state(), "presentmon"))
                corner = str(body.get("corner") or config().get("fps_corner") or "tl")[:2]
                fps.S["minimal"] = bool(config().get("fps_minimal", True))
                return self.send(200, fps.start(exe, deepscan.run_elevated, metrics.METRICS if metrics else None, corner, body.get("overlay", True) is not False))
            if p == "/api/setup/done":
                _cfg_update({"setup_done": now()})
                return self.send(200, {"ok": True})
            if p == "/api/setup/testkey":
                return self.send(200, test_key(str(body.get("key", "")), str(body.get("value", "")).strip()))
            if p == "/api/usage":
                # анонимный счётчик запусков: только с согласия (спрашиваем один раз на главной, меняется в ⚙)
                on = bool(body.get("on"))
                _cfg_update({"usage_ping": on, **({} if on else {"usage_last": ""})})
                if on:
                    threading.Thread(target=lambda: __import__("usage").ping(config(), _cfg_update, VERSION), daemon=True).start()
                return self.send(200, {"on": on})
            if p == "/api/quit":
                # «Выйти»: выключить сервер сразу, а не через 2 минуты после закрытия окна.
                # Если что-то идёт — без force только сообщаем, что именно (окно спросит, останавливать ли)
                run = [j for j in list(jobs.values()) if j["status"] == "running"]
                # только чтение сведений (телефон, железо, сводки, поиск мусора) выходу не мешает — оборвать его безопасно
                quiet = {"check_summary", "pc_summary", "ultra_summary", "deep_summary", "runtimes", "app_links", "health_history",
                         "browsers", "quarantine_list", "noise", "hardware", "devices", "phone_status", "phone_last", "hwcheck",
                         "changes", "diag", "junk_scan", "disk_analyze", "dups", "empty", "media", "file_why", "fixplan"}
                titles = {"junk_clean": "очистка мусора", "recycle": "перенос в Корзину", "shred": "надёжное удаление",
                          "uninstall": "удаление программы", "force_remove": "удаление программы", "force_remove_many": "удаление программ",
                          "appx_remove": "удаление приложения", "winget": "обновление программ", "sysfiles": "проверка системных файлов",
                          "net_diag": "проверка сети", "phone_scan": "проверка телефона", "phone_install": "загрузка Platform Tools",
                          "phone_uninstall": "удаление приложения с телефона", "restore_create": "создание точки восстановления",
                          "quarantine": "перенос в карантин", "extra_install": "установка антивируса", "prepare": "подготовка сканера",
                          "boot_trace": "запись загрузки Windows", "ai_delete": "удаление по совету агента", "trim": "оптимизация диска"}
                tasks = [titles.get(n, "фоновая задача") for n, t in list(TASKS.items()) if t.get("status") == "running" and n not in quiet]
                if (run or tasks) and not body.get("force"):
                    return self.send(409, {"error": "busy", "jobs": [j.get("tool_name") or j["tool"] for j in run], "tasks": tasks})
                for j in run:
                    stop_job(j["id"])
                _stop_helpers()
                threading.Timer(1.5, os._exit, [0]).start()
                return self.send(200, {"ok": True})
            if p == "/api/ping":
                return self.send(200, {"ok": True})
            if p == "/api/install":
                verb = "поиск" if manifest(body["tool"])["source"]["type"] == "manual" else \
                    "обновление" if body.get("update") else "установка"
                return self.send(200, {"ok": install_async(body["tool"], verb, bool(body.get("force")))})
            if p == "/api/config":
                with lock:
                    c = load_json(CONFIG_FILE, {})
                    for k in SECRET_KEYS:
                        if k in body:
                            c[k] = seal(str(body[k]).strip())     # на диске — только в зашифрованном виде
                    if "alerts_on" in body:
                        c["alerts_on"] = bool(body["alerts_on"])
                    for k, (lo, hi, dflt) in {"vt_files": (1, 100, 8), "fs_files": (1, 200, 20), "smart_mb": (10, 4000, 100)}.items():
                        if k in body:
                            c[k] = max(lo, min(hi, int(body[k] or dflt)))
                    if "folder_full" in body:
                        c["folder_full"] = bool(body["folder_full"])
                    if "send_missing" in body:
                        c["send_missing"] = bool(body["send_missing"])
                    if "sandbox_auto" in body:
                        c["sandbox_auto"] = bool(body["sandbox_auto"])
                    if "sandbox_volume" in body:
                        c["sandbox_volume"] = VOLUME[0] = max(0, min(100, int(body["sandbox_volume"])))
                    if "check_every_hours" in body:
                        c["check_every_hours"] = max(1, min(168, int(body["check_every_hours"])))
                    if body.get("lang") in ("ru", "en"):
                        c["lang"] = body["lang"]
                    save_json(CONFIG_FILE, c)
                return self.send(200, {"ok": True})
            if p == "/api/check":
                threading.Thread(target=check_updates, kwargs={"auto": True}, daemon=True).start()
                return self.send(200, {"ok": True})
            if p == "/api/auto":
                with lock:
                    st = state()
                    tool_state(st, body["tool"])["auto_update"] = bool(body["value"])
                    save_json(STATE_FILE, st)
                return self.send(200, {"ok": True})
            if p == "/api/dismiss":
                with lock:
                    st = state()
                    ts = tool_state(st, body["tool"])
                    ts["error"] = ts["blocked"] = None
                    save_json(STATE_FILE, st)
                return self.send(200, {"ok": True})
            if p == "/api/run":
                job = start_job(body["tool"], body["mode"], body.get("target"), body.get("batch"), bool(body.get("full")))
                return self.send(200, {"id": job["id"]})
            if p == "/api/task":
                return self.send(200, start_task(body["name"], body.get("args") or {}))
            if p == "/api/task/cancel":                 # «Перестать ждать» — задача заканчивает ожидание и отчитывается
                t = TASKS.get(body.get("name"))
                if t and t.get("status") == "running":
                    t["cancel"] = True
                return self.send(200, {"ok": bool(t)})
            if p == "/api/notify":
                # системное уведомление Windows, если окно ScanHub свёрнуто (не чаще раза в 3 секунды)
                global _last_notify
                if system and time.time() - _last_notify > 3:
                    _last_notify = time.time()
                    title, text = str(body.get("title", ""))[:120], str(body.get("text", ""))[:200]
                    threading.Thread(target=system.toast, args=("ScanHub: " + title, text or " "), daemon=True).start()
                return self.send(200, {"ok": True})
            if p == "/api/launch":
                # только фиксированный список системных окон, никаких произвольных команд
                what = body.get("what")
                uris = {"storagesense": "ms-settings:storagesense", "wu": "ms-settings:windowsupdate",
                        "wu_optional": "ms-settings:windowsupdate-optionalupdates", "defender": "windowsdefender:",
                        "startup": "ms-settings:startupapps", "privacy": "ms-settings:privacy", "gaming": "ms-settings:gaming-gamemode",
                        "storage": "ms-settings:storagesense", "apps": "ms-settings:appsfeatures", "recovery": "ms-settings:recovery",
                        "sysprotect": "SystemPropertiesProtection.exe", "rstrui": "rstrui.exe", "firewall": "wf.msc",
                        "proxy": "ms-settings:network-proxy", "coreisolation": "windowsdefender://coreisolation",
                        "threatsettings": "windowsdefender://threatsettings", "bitlocker": "control.exe /name Microsoft.BitLockerDriveEncryption",
                        "sound": "ms-settings:sound", "mic_privacy": "ms-settings:privacy-microphone", "cam_privacy": "ms-settings:privacy-webcam",
                        "bluetooth": "ms-settings:bluetooth", "mouse": "ms-settings:mousetouchpad", "typing": "ms-settings:typing",
                        "ease_keyboard": "ms-settings:easeofaccess-keyboard", "devmgmt": "devmgmt.msc", "mmsys": "control.exe mmsys.cpl"}
                if what in uris:
                    if " " in uris[what]:            # программа с параметрами (control.exe /name …)
                        subprocess.Popen(uris[what].split())
                    else:
                        os.startfile(uris[what])
                elif what and what.startswith("store:") and re.fullmatch(r"[\w.\-]+_[a-z0-9]+", what[6:]):
                    os.startfile(f"ms-windows-store://pdp/?PFN={what[6:]}")
                elif what == "cleanmgr":
                    subprocess.Popen(["cleanmgr.exe", "/d", "C"])
                elif what and what.startswith("steam_uninstall:") and what[16:].isdigit() and \
                        what[16:] in {g["appid"] for g in ((_last("junk_scan") or {}).get("finds") or {}).get("games", [])}:
                    os.startfile(f"steam://uninstall/{what[16:]}")      # окно удаления самого Steam: он сам спросит и уберёт игру
                elif what == "winget_upgrade":
                    _winget_upgrade()
                elif what in ("perfmon_rel", "eventvwr", "mdsched", "optionalfeatures"):
                    if what == "perfmon_rel":
                        # perfmon.exe в новых сборках требует прав администратора (WinError 740) — монитор стабильности
                        # открываем через Панель управления, там права не нужны
                        subprocess.Popen(["control.exe", "/name", "Microsoft.ActionCenter", "/page", "pageReliabilityView"])
                    else:
                        os.startfile({"eventvwr": "eventvwr.msc", "mdsched": "mdsched.exe", "optionalfeatures": "optionalfeatures.exe"}[what])
                elif what and what.startswith("winget_install:") and re.fullmatch(r"[\w.\-+]+", what[15:]):
                    subprocess.Popen(["cmd", "/k", "winget", "install", "--id", what[15:], "-e"], creationflags=subprocess.CREATE_NEW_CONSOLE)
                elif what and what.startswith("winget_one:") and re.fullmatch(r"[\w.\-+]+", what[11:]):
                    subprocess.Popen(["cmd", "/k", "winget", "upgrade", "--id", what[11:], "-e"], creationflags=subprocess.CREATE_NEW_CONSOLE)
                elif what in ("sfc_repair", "component_cleanup"):
                    admin_console(what)
                else:
                    return self.send(400, {"error": "неизвестное действие"})
                return self.send(200, {"ok": True})
            if p == "/api/ultra":
                return self.send(200, {"id": start_ultra(body.get("sel"))["id"]})
            if p == "/api/ultra/skip":                       # пропустить текущий дополнительный антивирус
                import extra_av
                with open(extra_av.CTL, "w", encoding="utf-8") as f:
                    f.write("skip")
                return self.send(200, {"ok": True})
            if p == "/api/updates":
                ids = body.get("ids")
                return self.send(200, {"id": start_updates(list(ids) if ids is not None else None,
                                                           list(ids or []) if body.get("force") else ())["id"]})
            if p == "/api/updates/skip":
                u = UPDATERS.get(body.get("id"))
                if u:
                    u.skip_current()
                return self.send(200, {"ok": bool(u)})
            if p == "/api/deep":
                return self.send(200, {"id": start_deep()["id"]})
            if p == "/api/kill":
                return self.send(200, {"name": metrics.kill(int(body["pid"]), body.get("name"), body.get("started"))})
            if p == "/api/stop":
                stop_job(body["id"])
                return self.send(200, {"ok": True})
            if p == "/api/pick":
                return self.send(200, {"path": pick(body.get("kind", "folder"))})
            if p == "/api/drop/locate":
                return self.send(200, {"paths": drop_locate(body.get("files") or [])})
            if p == "/api/drop/collect":
                return self.send(200, {"path": drop_collect(body.get("id"), body.get("paths") or [])})
            if p == "/api/open":
                path = body["path"]
                if os.path.exists(path):
                    subprocess.Popen(["explorer", "/select,", path] if os.path.isfile(path) else ["explorer", path])
                return self.send(200, {"ok": True})
            if p == "/api/ai/config":
                # провайдер, модель и ключи агента; ключи на диске — только зашифрованными
                prov = str(body.get("provider", ""))
                if prov and prov not in assistant.PROVIDERS:
                    return self.send(400, {"error": "неизвестный провайдер"})
                with lock:
                    c = load_json(CONFIG_FILE, {})
                    if "provider" in body:
                        c["ai_provider"] = prov
                    if "model" in body:
                        c["ai_model"] = str(body["model"])[:120]
                    if body.get("files") in assistant.FILE_MODES:
                        c["ai_files"] = body["files"]
                    if "web" in body:
                        c["ai_web"] = bool(body["web"])
                    if "verdict" in body:
                        c["ai_verdict"] = bool(body["verdict"])
                    if body.get("speed") in ("fast", "precise"):        # 2.2: «Быстро» / «Точно»
                        c["ai_speed"] = body["speed"]
                    for k in AI_KEYS:
                        if k in body:
                            v = str(body[k]).strip()
                            c[k] = "" if v == "-" else seal(v)
                    save_json(CONFIG_FILE, c)
                return self.send(200, assistant.cfg_view(config()))
            if p == "/api/ai/models":
                prov = str(body.get("provider") or config().get("ai_provider") or "")
                if prov not in assistant.PROVIDERS:
                    return self.send(400, {"error": "выбери провайдера"})
                try:
                    models = assistant.list_models(config(), prov)
                except assistant.AIError as e:
                    return self.send(200, {"models": [], "error": str(e)})
                extra = {}
                if prov == "antigravity":            # названия моделей для двух списков «модель» и «уровень»
                    import agents
                    extra["labels"] = {m: agents.AGY_MODELS.get(m, m) for m in models}
                return self.send(200, {"models": models, "default": assistant.default_model(prov, models), **extra})
            if p == "/api/ai/test":
                try:
                    old = config().get("ai_model")
                    text, switched = assistant.test(config())
                    if switched:                     # выбранная модель перегружена — запоминаем ту, что ответила
                        with lock:
                            c = load_json(CONFIG_FILE, {})
                            c["ai_model"] = switched
                            save_json(CONFIG_FILE, c)
                    return self.send(200, {"ok": True, "text": text, "switched": switched, "was": old,
                                           "cfg": assistant.cfg_view(config())})
                except assistant.AIError as e:
                    return self.send(200, {"ok": False, "error": str(e)})
            if p == "/api/procwho":                    # «Что это?» у процесса на главной: сразу — своя проверка, фоном — VirusTotal и агент
                import procwho
                try:
                    res = procwho.inspect(str(body.get("name", ""))[:120], body.get("pids") or [])
                except Exception as e:
                    report.record("что это за процесс", e)
                    return self.send(200, {"error": f"не получилось проверить: {e}"})
                jid = procwho.start(res, config(), assistant) if res.get("path") or res.get("count") else None
                return self.send(200, {**{k: v for k, v in res.items() if k != "facts"}, "job": jid})
            if p == "/api/ai/ask":
                kind = body.get("kind") if body.get("kind") in ("explain", "solve", "act", "review", "verdict") else "chat"
                cfg_ = config()
                if not cfg_.get("ai_provider"):
                    return self.send(400, {"error": "агент не настроен"})
                if kind == "verdict":
                    try:
                        body = {**body, **_verdict_payload(body)}
                    except Exception as e:
                        return self.send(400, {"error": str(e)})
                return self.send(200, {"id": assistant.start(kind, body, cfg_)["id"]})
            if p in ("/api/agent/tools", "/api/agent/call"):
                # инструменты ИИ-агента (mcp_server.py): только пока идёт его ответ и только с его одноразовым ключом
                import hmac
                job = assistant.JOBS.get(str(body.get("job", "")))
                key = self.headers.get("X-Agent-Key") or ""
                if not job or job.get("status") != "running" or not job.get("agent_key") or not hmac.compare_digest(key, job["agent_key"]):
                    return self.send(403, {"error": "нет доступа"})
                cfg_ = config()
                if p == "/api/agent/tools":
                    return self.send(200, {"tools": assistant.agent_tools(job, cfg_)})
                text = assistant.agent_call(job, cfg_, str(body.get("name", "")), body.get("args") or {})
                return self.send(200, {"text": text})
            if p == "/api/ai/cli":
                import agents
                prov = str(body.get("provider", ""))
                if prov not in agents.CLI:
                    return self.send(400, {"error": "неизвестная программа"})
                try:
                    if body.get("action") == "login":
                        agents.login(prov)
                    return self.send(200, agents.status(prov))
                except agents.AgentError as e:
                    return self.send(200, {"installed": False, "connected": False, "message": str(e)})
            if p == "/api/ai/chat":
                # сохранить разговор; если он о проверке — вместе со сводкой проверки (чтобы продолжить и после перезапуска)
                try:
                    ctx, extra = body.get("ctx") if isinstance(body.get("ctx"), dict) else None, None
                    base = assistant.JOBS.get(str((ctx or {}).get("job") or ""))
                    if base and base.get("context"):
                        extra = {"context": base["context"], "answer": base.get("answer") or ""}
                    return self.send(200, chats.save(body.get("id"), body.get("msgs"), title=body.get("title"), ctx=ctx,
                                                     ctx_text=extra, auto_title=body.get("auto_title")))
                except ValueError as e:
                    return self.send(400, {"error": str(e)})
            if p == "/api/ai/chat_edit":
                try:
                    return self.send(200, chats.rename(body.get("id"), title=body.get("title"), pin=body.get("pin")))
                except ValueError as e:
                    return self.send(400, {"error": str(e)})
            if p == "/api/ai/chat_del":
                return self.send(200, {"deleted": chats.delete(body.get("id"), everything=body.get("all") is True)})
            if p == "/api/ai/memory":
                # забыть одну заметку, все или выключить/включить память
                if "on" in body:
                    with lock:
                        c = load_json(CONFIG_FILE, {})
                        c["ai_memory"] = bool(body["on"])
                        save_json(CONFIG_FILE, c)
                n = chats.forget(body.get("id"), everything=body.get("all") is True) if (body.get("id") or body.get("all")) else 0
                return self.send(200, {"memory": chats.memory(), "on": config().get("ai_memory", True), "forgot": n})
            if p == "/api/ai/stop":
                j = assistant.JOBS.get(body.get("id"))
                if j:
                    j["stop"] = True
                return self.send(200, {"ok": bool(j)})
            if p == "/api/wipe":
                # история проверок, журналы, перетащенные копии файлов, итоги ультра проверки и разбора сбоев.
                # Не трогаем: ключи (удаляются в Настройках), резервные копии для «вернуть как было» и карантин
                n = 0
                with lock:
                    for f in [HISTORY_FILE, ULTRA_FILE, os.path.join(DATA, "diag.json"), assistant.CACHE] + glob.glob(os.path.join(LOGS, "*")):
                        try:
                            os.remove(f)
                            n += 1
                        except OSError:
                            pass
                    shutil.rmtree(DROP, ignore_errors=True)
                    shutil.rmtree(os.path.join(DATA, "reports"), ignore_errors=True)     # копии отчётов HiJackThis и т. п.
                return self.send(200, {"removed": n})
            if p == "/api/link":
                url = str(body["url"])
                if urllib.parse.urlsplit(url).scheme == "https" and ((urllib.parse.urlsplit(url).hostname or "").lower() in link_hosts()
                                                                     or (body.get("ai") and url in assistant.ANSWER_LINKS)):
                    webbrowser.open(url)
                else:
                    return self.send(400, {"error": "эту ссылку ScanHub не открывает"})
                return self.send(200, {"ok": True})
        except Exception as e:
            if isinstance(e, (ConnectionError, BrokenPipeError)):    # окно закрыли или перезагрузили посреди ответа — не ошибка ScanHub
                return
            if not isinstance(e, (RuntimeError, PermissionError, FileNotFoundError)):
                report.record(f"POST {p}", e)
            return self.send(400, {"error": str(e)})
        self.send(404, {"error": "not found"})


CLIENT_ERRS = 0
WATCHER = alerts.Watcher(metrics.METRICS, lambda: config().get("alerts_on", True)) if alerts else None

STATIC = {"/logo.svg": "image/svg+xml", "/logo-small.svg": "image/svg+xml", "/icon-32.png": "image/png",
          "/icon-256.png": "image/png", "/scanhub.ico": "image/x-icon",
          "/app.css": "text/css; charset=utf-8", "/core.js": "text/javascript; charset=utf-8",
          "/res.js": "text/javascript; charset=utf-8", "/panels.js": "text/javascript; charset=utf-8",
          "/pages.js": "text/javascript; charset=utf-8", "/ultra.js": "text/javascript; charset=utf-8", "/fix.js": "text/javascript; charset=utf-8",
          "/ai.js": "text/javascript; charset=utf-8", "/chats.js": "text/javascript; charset=utf-8", "/scenes.js": "text/javascript; charset=utf-8", "/stage.js": "text/javascript; charset=utf-8", "/bug.js": "text/javascript; charset=utf-8",
          "/history.js": "text/javascript; charset=utf-8", "/i18n.js": "text/javascript; charset=utf-8",
          "/devices.js": "text/javascript; charset=utf-8", "/phone.js": "text/javascript; charset=utf-8", "/setup.js": "text/javascript; charset=utf-8", "/game.js": "text/javascript; charset=utf-8", "/hero.js": "text/javascript; charset=utf-8", "/summary.js": "text/javascript; charset=utf-8", "/verdict.js": "text/javascript; charset=utf-8",
          "/motion.js": "text/javascript; charset=utf-8",
          "/en.json": "application/json; charset=utf-8"}


def ui_version():
    # все модули и файлы окна — раньше список был ручным, и новые файлы (i18n.js, history.js…) не обновляли окно
    files = [UI_FILE] + glob.glob(os.path.join(ROOT, "*.py")) + glob.glob(os.path.join(ROOT, "ui", "*.*"))
    return int(max(os.path.getmtime(f) for f in files if os.path.exists(f)))


# что Edge сам докачивает в профиль окна (сотни МБ) — окну ScanHub это не нужно
WINDOW_JUNK = ("component_crx_cache", "ProvenanceData", "Edge Wallet", "Edge Entity Extraction", "extensions_crx_cache", "Crashpad",
               "OnDeviceHeadSuggestModel", "Subresource Filter", "WidevineCdm", "edge_shopping", "Edge Shopping", "BrowserMetrics",
               "optimization_guide_model_store", "OptimizationHints", "Speech Recognition", "TrustTokenKeyCommitments",
               "MEIPreload", "hyphen-data", "Edge Travel", "EdgeWallet", "Edge Copilot", "SmartScreen")


def prune_window_profile():
    """Чистит профиль окна от компонентов Edge: без этого он вырастает до ~450 МБ. Занятое (окно открыто) пропускается."""
    base = os.path.join(DATA, "window")
    for name in WINDOW_JUNK:
        shutil.rmtree(os.path.join(base, name), ignore_errors=True)
    for sub in ("Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache", "Service Worker"):
        shutil.rmtree(os.path.join(base, "Default", sub), ignore_errors=True)
    # Edge берёт значок окна и кнопки на панели задач из своего кэша значков сайтов — после смены логотипа там
    # оставался старый. При новой версии ScanHub кэш значков профиля окна стирается (окно закрыто — файлы свободны).
    mark = os.path.join(base, "icons.version")
    try:
        old = open(mark, encoding="utf-8").read().strip()
    except OSError:
        old = ""
    if old != VERSION and os.path.isdir(os.path.join(base, "Default")):
        left = 0
        for name in ("Favicons", "Favicons-journal", "HubApps Icons", "HubApps Icons-journal",
                     "JumpListIconsRecentClosed", "JumpListIconsRecentWorkspacesV2", "JumpListIconsMostVisited"):
            p = os.path.join(base, "Default", name)
            try:
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
            except FileNotFoundError:
                pass
            except OSError:
                left += 1
        if not left:
            with open(mark, "w", encoding="utf-8") as f:
                f.write(VERSION)


WIN_SEEN = [0.0]


def _webview2_ok():
    """Движок WebView2 есть в Windows 11 всегда; в Windows 10 — если его поставили Edge, Office или другие программы."""
    return bool(_webview2_version())


def _webview2_version():
    import winreg
    guid = r"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    for root, key in ((winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}"),
                      (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
                      (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{guid}")):
        try:
            with winreg.OpenKey(root, key) as k:
                v = winreg.QueryValueEx(k, "pv")[0]
                if v and v != "0.0.0.0":
                    return str(v)
        except OSError:
            continue
    return ""


def open_window():
    """Своё окно ScanHub (ScanHub.exe --window, WebView2, без рамки Edge). Если движка нет или окно не открыло страницу
    за 25 с — как раньше, через Edge. config window = "edge" — всегда через Edge."""
    url = f"http://{HOST}:{PORT}/"
    host = os.path.join(ROOT, "ScanHub.exe")
    if (os.path.exists(host) and os.path.exists(os.path.join(ROOT, "window", "Microsoft.Web.WebView2.Core.dll"))
            and config().get("window") != "edge" and _webview2_ok()):
        t0 = time.time()
        try:
            p = subprocess.Popen([host, "--window", url, os.path.join(DATA, "webview")])

            def fallback():
                for _ in range(50):
                    time.sleep(0.5)
                    if WIN_SEEN[0] >= t0:
                        return
                    if p.poll() == 20:                 # 2.5: окно уже было открыто — его развернули, второе не нужно
                        return
                    if p.poll() is not None and p.returncode != 0:
                        break
                if WIN_SEEN[0] < t0:
                    # 2.5: окно само пишет текст своей ошибки — в журнал вместе с кодом и версией движка
                    why = ""
                    try:
                        ef = os.path.join(DATA, "webview", "window-error.txt")
                        why = open(ef, encoding="utf-8", errors="replace").read().strip()[:600]
                        os.remove(ef)
                    except OSError:
                        pass
                    report.record("своё окно ScanHub", RuntimeError(f"не открылось (код {p.poll()}, WebView2 {_webview2_version() or '?'})"
                                                                    f"{': ' + why if why else ''} — открываю через Edge"))
                    _open_edge(url)
            threading.Thread(target=fallback, daemon=True).start()
            return
        except OSError:
            pass
    _open_edge(url)


def _open_edge(url):
    if os.path.exists(EDGE):
        prune_window_profile()
        # отдельный чистый профиль: расширения обычного браузера с доступом «ко всем сайтам» не видят окно ScanHub
        # и не могут прочитать его ключ доступа, чтобы управлять приложением
        subprocess.Popen([EDGE, f"--app={url}", "--window-size=1280,860", f"--user-data-dir={os.path.join(DATA, 'window')}",
                          "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
                          "--disable-component-update", "--disable-background-networking", "--disable-domain-reliability",
                          "--disk-cache-size=20000000", "--disable-breakpad",
                          # свёрнутое окно не «засыпает»: иначе оно перестаёт подавать сигнал «я открыто» и сервер закрывается
                          "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                          "--disable-backgrounding-occluded-windows",
                          "--disable-features=msEdgeSidebarV2,msUndersideButton,msShoppingExp,msEdgeWallet,EdgeEntityExtraction,"
                          "msEdgeCopilot,OptimizationGuideModelDownloading,OptimizationHints,IntensiveWakeUpThrottling"])
    else:
        webbrowser.open(url)


def protect_folder():
    """Код ScanHub запускается и с правами администратора, поэтому менять его должны только владелец, система и администраторы.
    На диске D: по умолчанию любой вошедший пользователь может менять файлы — убираем унаследованные права (один раз).
    Вернуть как было: icacls D:\\ScanHub /reset /T"""
    mark = os.path.join(DATA, "acl.ok")
    if os.path.exists(mark):
        return
    try:
        out = quiet.run(["whoami", "/user", "/fo", "csv", "/nh"], text=True).stdout
        sid = out.strip().split(",")[-1].strip('"')
        if not sid.startswith("S-1-5-21-"):
            return
        grant = ["icacls", ROOT, "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"]
        # сначала явные права, и только потом — отключить унаследованные: при сбое на втором шаге доступ не теряется
        if quiet.run(grant).returncode == 0 and \
                quiet.run(["icacls", ROOT, "/inheritance:r", "/Q"]).returncode == 0:
            open(mark, "w").write(now())
    except Exception:
        pass


# ---------------------------------------------------------------- «Проверить в ScanHub» в меню правой кнопки
# Только HKCU (без прав администратора) и только для этой учётной записи. Файл передаётся окну через data\pending_check.json:
# туда может писать только сам пользователь, а сайт в браузере не может ни создать файл, ни вызвать ScanHub без ключа.
PENDING = os.path.join(DATA, "pending_check.json")
CTX_KEYS = (r"Software\Classes\*\shell\ScanHubCheck", r"Software\Classes\Directory\shell\ScanHubCheck")


def ctxmenu_on():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CTX_KEYS[0] + r"\command"):
            return True
    except OSError:
        return False


def launch_cmd():
    """Чем запускать ScanHub: ScanHub.exe рядом (у него своя иконка) или pythonw + scanhub.py."""
    exe = os.path.join(ROOT, "ScanHub.exe")
    if os.path.exists(exe):
        return exe, "", exe
    return sys.executable.replace("python.exe", "pythonw.exe"), f'"{os.path.join(ROOT, "scanhub.py")}"', os.path.join(ROOT, "ui", "scanhub.ico")


def ctxmenu_set(enable):
    import winreg
    exe, script, icon = launch_cmd()
    for i, key in enumerate(CTX_KEYS):
        if enable:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
                winreg.SetValueEx(k, "MUIVerb", 0, winreg.REG_SZ, "Проверить в ScanHub" if i == 0 else "Проверить папку в ScanHub")
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f'"{exe}" {script + " " if script else ""}--check "%1"')
        else:
            for sub in (key + r"\command", key):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass
    return ctxmenu_on()


def ctxmenu_startup():
    """«Проверить в ScanHub» включён по умолчанию: при первом запуске добавляем пункт; если человек потом выключил его
    в Настройках — больше не трогаем. Если пункт есть — обновляем пути (папку ScanHub могли перенести)."""
    try:
        c = load_json(CONFIG_FILE, {})
        if not c.get("ctx_menu_set"):
            ctxmenu_set(True)
            with lock:
                c = load_json(CONFIG_FILE, {})
                c["ctx_menu_set"] = True
                save_json(CONFIG_FILE, c)
        elif ctxmenu_on():
            ctxmenu_set(True)
    except Exception as e:
        report.record("меню «Проверить в ScanHub»", e)


APP_LINKS_PS = r"""$a = $env:SH_ARGS | ConvertFrom-Json
$sh = New-Object -ComObject WScript.Shell
$places = @([Environment]::GetFolderPath('Desktop'), (Join-Path ([Environment]::GetFolderPath('Programs')) ''))
$out = @()
foreach ($d in $places) {
  $p = Join-Path $d 'ScanHub.lnk'
  if ($a.create) { $l = $sh.CreateShortcut($p); $l.TargetPath = $a.exe; $l.Arguments = $a.args; $l.WorkingDirectory = $a.root
    $l.IconLocation = $a.icon + ',0'; $l.Description = 'ScanHub — проверка и обслуживание Windows'; $l.Save() }
  $ok = $false
  if (Test-Path $p) { $l = $sh.CreateShortcut($p); $ok = ($l.TargetPath -like ($a.root + '*')) -or ($l.Arguments -like ('*' + $a.root + '*')) }
  $out += [pscustomobject]@{ where = $d; ok = $ok }
}
@($out) | ConvertTo-Json -Compress"""


# ---------------------------------------------------------------- удаление ScanHub с компьютера

LINKS_DEL_PS = r"""$a = $env:SH_ARGS | ConvertFrom-Json
$sh = New-Object -ComObject WScript.Shell
$n = 0
foreach ($d in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) {
  Get-ChildItem -LiteralPath $d -Filter '*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
    $l = $sh.CreateShortcut($_.FullName)
    if (($l.TargetPath -like ($a.root + '*')) -or ($l.Arguments -like ('*' + $a.root + '*'))) { Remove-Item -LiteralPath $_.FullName -Force; $n++ } } }
$n"""


def self_traces():
    """Что ScanHub оставил в системе вне своей папки — для окна «Удалить ScanHub»."""
    pf_dir = os.path.dirname(metrics.SENSORS_SCRIPT) if metrics else ""
    q = os.path.join(DATA, "quarantine")
    try:
        links = [i for i in app_links(False).get("items", []) if i.get("ok")]
    except Exception:
        links = []
    hosts = system.hosts_status() if system else {}
    rows = load_json(CHANGES_FILE, [])
    T = [
        {"id": "ctx", "title": "Пункт «Проверить в ScanHub» в меню правой кнопки", "found": ctxmenu_on(), "admin": False},
        {"id": "links", "title": "Ярлыки ScanHub на рабочем столе и в «Пуске»", "found": bool(links), "admin": False},
        {"id": "watch", "title": "Сторож — задача планировщика (проверка раз в 15 минут)", "found": bool(system and system.watch_status().get("enabled")), "admin": False},
        {"id": "sensors", "title": "Датчики Lenovo — задача планировщика и скрипт в Program Files", "found": bool(metrics and metrics.sensors_installed()), "admin": True},
        {"id": "memclean", "title": "Полная очистка памяти — задача планировщика и скрипт", "found": bool(system and system.memclean_installed()), "admin": True},
        {"id": "hosts", "title": "Блокировка майнинг-сайтов в файле hosts", "found": bool(hosts.get("enabled")), "admin": True},
        {"id": "polygon", "title": "Запись о клетке Mirage в Windows", "found": polygon.box.known(), "admin": False},
        {"id": "toast", "title": "Имя ScanHub в уведомлениях Windows", "found": bool(system and system.toast_name(None)), "admin": False},
        {"id": "pf", "title": "Папки ScanHub в Program Files и ProgramData",
         "found": bool(pf_dir and os.path.isdir(pf_dir)) or os.path.isdir(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ScanHub")), "admin": True},
    ]
    return {"traces": T, "root": ROOT, "quarantine": len(os.listdir(q)) if os.path.isdir(q) else 0,
            "undo": sum(1 for r in rows if r.get("undo") and not r.get("undone") and not r.get("superseded"))}


def uninstall_self(delete_folder):
    """Убрать всё, что ScanHub оставил в системе; по желанию — и саму папку (после выхода, отдельным процессом)."""
    info = self_traces()
    found = {t["id"] for t in info["traces"] if t["found"]}
    done, errors = [], []
    if "ctx" in found:
        ctxmenu_set(False)
        done.append("ctx")
    if "links" in found:
        system.ps(LINKS_DEL_PS, env={"SH_ARGS": json.dumps({"root": ROOT})}, timeout=60)
        done.append("links")
    if "toast" in found:
        system.toast_name(False)
        done.append("toast")
    if "polygon" in found:
        polygon.box.forget()
        done.append("polygon")
    if "watch" in found:
        system.watch_set(False)
        done.append("watch")
    ops = []
    if "sensors" in found:
        ops += [{"type": "run", "cmd": ["schtasks", "/End", "/TN", metrics.SENSORS_TASK], "timeout": 30},
                {"type": "run", "cmd": ["schtasks", "/Delete", "/TN", metrics.SENSORS_TASK, "/F"], "timeout": 30}]
    if "memclean" in found:
        ops += [{"type": "run", "cmd": ["schtasks", "/Delete", "/TN", system.MEMCLEAN_TASK, "/F"], "timeout": 30}]
    if "hosts" in found:
        hn = system.hosts_prepare(False)
        ops += [{"type": "copy", "src": hn, "dst": system.HOSTS, "sha256": sha256(hn)},
                {"type": "run", "cmd": ["ipconfig", "/flushdns"], "timeout": 60}]
    if found & {"sensors", "memclean", "pf"}:
        ops += [{"type": "rmtree", "path": os.path.dirname(metrics.SENSORS_SCRIPT)},
                {"type": "rmtree", "path": os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ScanHub")}]
    if delete_folder:
        # часть отчётов сканеров создана от администратора — отдаём их своей учётной записи, иначе папка удалится не целиком
        sid = quiet.run(["whoami", "/user", "/fo", "csv", "/nh"], text=True).stdout.strip().split(",")[-1].strip('"')
        if sid.startswith("S-1-5-21-"):
            ops += [{"type": "run", "cmd": ["icacls", ROOT, "/grant", f"*{sid}:(OI)(CI)F", "/T", "/C", "/Q"], "timeout": 300}]
    if ops:
        try:
            res = deepscan.run_elevated(ops, timeout=600)
            done += [x for x in ("sensors", "memclean", "hosts", "pf") if x in found]
            if not all(r.get("ok") for r in res):
                errors.append("часть системных шагов не выполнилась")
        except PermissionError:
            errors.append("окно администратора отменено — системные задачи и hosts остались")
            if delete_folder:
                return {"done": done, "errors": errors, "folder": False}
    if delete_folder:
        # отдельный процесс ждёт, пока ScanHub и его окно закроются, и удаляет папку (до минуты попыток)
        cmd = (f'cmd /d /c "for /l %i in (1,1,30) do @(ping -n 3 127.0.0.1 >nul & rmdir /s /q "{ROOT}" 2>nul & '
               f'if not exist "{ROOT}" exit)"')
        for flags in (NO_WINDOW | 0x00000200 | 0x01000000, NO_WINDOW | 0x00000200):   # вне задания (job) ScanHub, если Windows разрешает
            try:
                subprocess.Popen(cmd, cwd=os.environ.get("SystemRoot", r"C:\Windows"), close_fds=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
                break
            except PermissionError:
                continue
    threading.Timer(2.5, os._exit, [0]).start()        # ScanHub больше не нужен — выключаемся
    return {"done": done, "errors": errors, "folder": bool(delete_folder)}


def app_links(create=False):
    """Ярлыки ScanHub на рабочем столе и в «Пуске» (для портативной версии — её не нужно устанавливать)."""
    exe, script, icon = launch_cmd()
    res = system.ps(APP_LINKS_PS, env={"SH_ARGS": json.dumps({"create": create, "exe": exe, "args": script, "icon": icon, "root": ROOT})}, timeout=60)
    items = system.as_list(res)
    return {"ok": bool(items) and all(i.get("ok") for i in items), "items": items}


def check_from_menu(path):
    """Запуск из меню «Проверить в ScanHub»: передать файл окну (открыть его, если окна нет)."""
    path = os.path.abspath(path)
    if not os.path.exists(path):
        return
    os.makedirs(DATA, exist_ok=True)
    with open(PENDING + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"path": path, "kind": "folder" if os.path.isdir(path) else "file", "t": time.time()}, f, ensure_ascii=False)
    os.replace(PENDING + ".tmp", PENDING)
    if already_running():
        try:
            with urllib.request.urlopen(f"http://{HOST}:{PORT}/api/hello", timeout=2) as r:
                alive = json.load(r).get("window")
        except Exception:
            alive = False
        if not alive:
            open_window()
        return True
    return False


def take_pending():
    try:
        p = json.load(open(PENDING, encoding="utf-8"))
        os.remove(PENDING)
    except (OSError, ValueError):
        return {}
    if time.time() - p.get("t", 0) > 300 or not os.path.exists(p.get("path", "")):
        return {}
    PICKED.add(os.path.normpath(p["path"]))          # выбрал сам человек — как в окне выбора файла
    return {"path": p["path"], "kind": p.get("kind", "file")}


class Server(http.server.ThreadingHTTPServer):
    # окно при открытии раздела шлёт десяток запросов разом; со стандартной очередью на 5 подключений
    # Windows отбрасывает лишние — в окне «Failed to fetch» / ERR_CONNECTION_REFUSED
    request_queue_size = 128
    daemon_threads = True
    # порт только наш: по умолчанию Python разрешает другим программам сесть на тот же порт, и Windows
    # раздаёт подключения как попало (окно открывало чужой сервер, а ScanHub запускался по второму разу)
    allow_reuse_address = False

    def server_bind(self):
        import socket
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


PORT_FILE = os.path.join(DATA, "port")
PORTS = tuple(range(8765, 8776))          # 8765 занят чужой программой — берём следующий свободный


def _is_scanhub(port):
    try:
        with urllib.request.urlopen(f"http://{HOST}:{port}/api/hello", timeout=2) as r:
            return json.load(r).get("app") == "scanhub"
    except Exception:
        return False


def already_running():
    """Уже запущен ли ScanHub: на порту из прошлого запуска или на 8765. Найденный порт становится текущим."""
    global PORT
    ports = []
    try:
        ports.append(int(open(PORT_FILE, encoding="utf-8").read().strip()))
    except (OSError, ValueError):
        pass
    for p in dict.fromkeys(ports + [8765]):
        if p in PORTS and _is_scanhub(p):
            PORT = p
            return True
    return False


def bind_server(prefer=None, wait=0):
    """Занять порт ScanHub (по возможности prefer, иначе первый свободный из PORTS) и запомнить его."""
    global PORT
    t0 = time.time()
    while True:
        for p in ([prefer] if prefer else []) + [x for x in PORTS if x != prefer]:
            try:
                srv = Server((HOST, p), Handler)
            except OSError:
                if prefer and p == prefer and time.time() - t0 < wait:
                    break                          # ждём, пока старый ScanHub освободит свой порт
                continue
            PORT = p
            try:
                os.makedirs(DATA, exist_ok=True)
                with open(PORT_FILE, "w", encoding="utf-8") as f:
                    f.write(str(p))
            except OSError:
                pass
            return srv
        else:
            return None
        time.sleep(0.5)


def _stop_helpers():
    """Выход: погасить то, что ScanHub запускал сам и что живёт отдельным процессом (сервер adb, счётчик FPS)."""
    if "fps" in sys.modules:
        try:
            sys.modules["fps"].stop()
        except Exception:
            pass
    if "phone" in sys.modules:
        try:
            sys.modules["phone"].stop_server()
        except Exception:
            pass
    try:
        if deepscan:
            deepscan.broker_stop()                     # помощник ультра проверки с правами администратора — сразу, не по тайм-ауту
    except Exception:
        pass


def idle_watch():
    while True:
        time.sleep(15)
        running = any(j["status"] == "running" for j in list(jobs.values())) or \
            any(t.get("status") == "running" for t in list(TASKS.values())) or \
            ("fps" in sys.modules and sys.modules["fps"].S.get("on"))       # идёт игра с показом FPS — окно ScanHub можно закрыть
        if not running and not busy and time.time() - last_ping > IDLE_EXIT:
            _stop_helpers()
            os._exit(0)


KEY_TESTS = {   # безопасный запрос с ключом: отпечаток тестового файла EICAR — его знают все сервисы
    "virustotal_key": ("https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "x-apikey", {}),
    "filescan_key": ("https://www.filescan.io/api/reputation/hash?sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "X-Api-Key", {}),
    "metadefender_key": ("https://api.metadefender.com/v4/apikey/", "apikey", {}),
    "hybrid_key": ("https://hybrid-analysis.com/api/v2/key/current", "api-key", {"User-Agent": "Falcon Sandbox"}),
    "bazaar_key": (services.Bazaar.API, "Auth-Key", {"Content-Type": "application/x-www-form-urlencoded"}),
}


def test_key(name, value):
    """Проверить ключ сервиса одним запросом: {ok, text}. Ключ никуда, кроме самого сервиса, не уходит."""
    if name not in KEY_TESTS or not value:
        return {"ok": False, "text": "пустой ключ"}
    url, header, extra = KEY_TESTS[name]
    try:
        data = b"query=get_info&hash=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" if name == "bazaar_key" else None      # эта база отвечает только на POST
        code, body = services.request(url, {header: value, "accept": "application/json", **extra}, data, timeout=20)
    except Exception as e:
        return {"ok": None, "text": f"сервис не ответил: {getattr(e, 'reason', e)} — ключ сохраню, проверю позже"}
    if code in (200, 404):
        return {"ok": True, "text": "ключ работает"}
    if code in (401, 403):
        return {"ok": False, "text": "сервис не принял ключ — проверь, что скопирован целиком"}
    if code == 429:
        return {"ok": True, "text": "ключ верный, но сейчас лимит запросов — это нормально"}
    return {"ok": None, "text": f"сервис ответил {code} — ключ сохраню, проверю при первой проверке"}


def _cfg_update(d):
    with lock:
        c = load_json(CONFIG_FILE, {})
        c.update(d)
        save_json(CONFIG_FILE, c)


def _health_snapshot_later():
    """Снимок истории здоровья раз в сутки — через минуту после запуска, чтобы не мешать открытию окна."""
    time.sleep(60)
    try:
        __import__("health_history").snapshot()
    except Exception as e:
        report.record("история здоровья", e)


def _replies_loop():
    """Ответы автора на мои сообщения: через 20 с после запуска и раз в 30 минут, пока ScanHub открыт."""
    time.sleep(20)
    while True:
        try:
            n = report.check_replies(config())
            if n:
                _notify("автор ответил на твоё сообщение", "Открой ScanHub → «Написать автору» → «Мои сообщения»")
        except Exception:
            pass                               # нет интернета или посредник старый — попробуем позже
        _errors_auto()
        time.sleep(1800)


def _errors_auto():
    """2.5: галочка «Отправлять ошибки ScanHub автору сами» — не чаще раза в 6 часов, только новые виды ошибок."""
    if not config().get("errors_auto"):
        return
    try:
        last = report._sent_state().get("last_sent")
        if last and (datetime.now() - datetime.fromisoformat(last)).total_seconds() < 6 * 3600:
            return
        if report.pending(True)["groups"]:
            report.send_errors(VERSION, config(), auto=True)
    except Exception:
        pass                                   # нет связи — попробуем через полчаса (в журнал не пишем: это породило бы новую «ошибку»)


def main():
    if "--elevated-b64" in sys.argv:
        deepscan.elevated_main(sys.argv[sys.argv.index("--elevated-b64") + 1])
        return
    if "--broker-b64" in sys.argv:              # помощник с правами администратора на время ультра проверки
        deepscan.broker_main(sys.argv[sys.argv.index("--broker-b64") + 1])
        return
    if "--check" in sys.argv:                  # «Проверить в ScanHub» из меню правой кнопки
        i = sys.argv.index("--check")
        if i + 1 < len(sys.argv) and check_from_menu(sys.argv[i + 1]):
            return                             # ScanHub уже запущен — окно подхватит файл само
    if "--watch-once" in sys.argv:
        system.watch_once()
        return
    if "--update-all" in sys.argv:
        res = check_updates(auto=False)
        st = state()
        for tid, ver in res.items():
            ts = st["tools"].get(tid, {})
            if ts.get("installed") and ts["installed"] != ver and auto_on(manifest(tid), ts):
                print(f"{tid}: {ts['installed']} -> {ver}")
                try:
                    install(tid, lambda s: None)
                except Exception as e:
                    print(f"  ошибка: {e}")
        return
    tidy()
    # отодвинутые при обновлении занятые файлы (ScanHub.exe, библиотеки окна)
    for old in [f for d in ("", "window", "launcher", "python") for f in glob.glob(os.path.join(ROOT, d, "*.old"))]:
        try:
            os.remove(old)
        except OSError:
            pass
    if "--after-update" in sys.argv:            # перезапуск после обновления: ждём, пока старый сервер освободит порт
        try:
            prev = int(open(PORT_FILE, encoding="utf-8").read().strip())
        except (OSError, ValueError):
            prev = PORT
        server = bind_server(prefer=prev, wait=20)
    else:
        if already_running():
            open_window()
            return
        server = bind_server(prefer=PORT)
    if not server:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, "Все порты ScanHub (8765–8775) заняты другими программами. Перезагрузи компьютер "
                                               "и открой ScanHub снова.", "ScanHub", 0x10)
        return
    threading.Thread(target=protect_folder, daemon=True).start()
    threading.Thread(target=updater_loop, daemon=True).start()
    threading.Thread(target=_health_snapshot_later, daemon=True).start()
    threading.Thread(target=_replies_loop, daemon=True).start()
    threading.Thread(target=lambda: __import__("usage").loop(config, _cfg_update, VERSION), daemon=True).start()
    threading.Thread(target=ctxmenu_startup, daemon=True).start()
    threading.Thread(target=lambda: ultra_report.seed(load_json(ULTRA_FILE, None)), daemon=True).start()
    if "--no-window" not in sys.argv:
        threading.Thread(target=idle_watch, daemon=True).start()
        if "--no-open" not in sys.argv:          # перезапуск сервера: открытое окно подхватит новую версию само
            open_window()
    server.serve_forever()


if __name__ == "__main__":
    main()
