"""Онлайн-сервисы проверки: VirusTotal и Filescan.io.

По умолчанию отправляется только SHA-256 файла (сам файл не уходит никуда).
Загрузка файла целиком — по явной кнопке или если человек включил «отправлять файл, если его нет в базах».
"""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import http.client
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import appcode
import gaps
import live

RISKY = {".exe", ".dll", ".scr", ".msi", ".com", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
         ".wsf", ".hta", ".jar", ".lnk", ".zip", ".rar", ".7z", ".iso", ".img", ".docm", ".xlsm", ".pptm", ".apk",
         ".py", ".appx", ".msix", ".cpl", ".pif"}
MAX_UPLOAD = 32 * 1024 * 1024
BIG_UPLOAD = 200 * 1024 * 1024       # предел для MetaDefender
VT_UPLOAD = 650 * 1024 * 1024        # больше не принимает сам VirusTotal
# сами отправляются только программы и скрипты: в документах и архивах бывает личное, для них остаётся кнопка
AUTO_UPLOAD = {".exe", ".dll", ".scr", ".msi", ".com", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
               ".jar", ".lnk", ".apk", ".appx", ".msix", ".cpl", ".pif"}


class ServiceError(Exception):
    pass


class LostError(ServiceError):
    """Интернет пропал посреди отправки: можно попробовать ещё раз."""


class SentError(ServiceError):
    """Файл ушёл, но ответа не дождались: это не «не отправлен»."""


def nap(seconds, stopped):
    """Пауза (лимит ключа, ожидание анализа), которую прерывает кнопка «Остановить»."""
    end = time.time() + max(0, seconds)
    while time.time() < end:
        if stopped and stopped():
            raise ServiceError("остановлено")
        time.sleep(min(0.5, end - time.time()) if end > time.time() else 0)


def sha256(path):
    h, size, n = hashlib.sha256(), os.path.getsize(path) or 1, 0
    live.stage("hash", pct=0)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
            live.tell(pct=min(1, n / size))
    live.stage("ask", sha=h.hexdigest(), pct=None)
    return h.hexdigest()


def files_for(target, limit):
    """Файл — он сам; папка — до limit самых свежих «опасных» файлов."""
    if os.path.isfile(target):
        return [target], 0
    found, hidden = [], set()                              # hidden: программы под чужим расширением
    for root, _, names in os.walk(target):
        for n in names:
            ext, p = os.path.splitext(n)[1].lower(), os.path.join(root, n)
            fake = ext in gaps.PLAIN_EXT and gaps.program_inside(p)
            if fake:
                hidden.add(p)
            if fake or ext in RISKY:
                try:
                    found.append((os.path.getmtime(p), p))
                except OSError:
                    pass
    # сначала программы и скрипты (их чаще всего подменяют), потом библиотеки и архивы; внутри — самые свежие
    prio = lambda p: 0 if p in hidden or p.lower().endswith((".exe", ".msi", ".scr", ".com")) else 1 if p.lower().endswith((".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".jar")) else 2
    found.sort(key=lambda x: (prio(x[1]), -x[0]))
    return [p for _, p in found[:limit]], max(0, len(found) - limit)


class Body:
    """Файл уходит кусками прямо с диска. Предел времени тогда действует на кусок, а не на весь файл: на медленном
    интернете большой файл отправляется полчаса, и это не ошибка. Заодно виден процент и работает «Остановить»."""

    def __init__(self, head, path, tail, stopped=None, progress=None):
        self.head, self.path, self.tail = head, path, tail
        self.stopped, self.progress = stopped, progress
        self.parts, self.size = [], len(head) + os.path.getsize(path) + len(tail)
        self.rewind()

    def __len__(self):
        return self.size

    def rewind(self):
        self.close()
        self.parts = [io.BytesIO(self.head), open(self.path, "rb"), io.BytesIO(self.tail)]
        self.sent, self.t0, self.shown = 0, time.time(), 0.0

    def close(self):
        for p in self.parts:
            p.close()
        self.parts = []

    def __del__(self):
        self.close()

    def read(self, n=-1):
        if self.stopped and self.stopped():
            raise ServiceError("остановлено")
        n = min(n, 16384) if n and n > 0 else 16384
        while self.parts:
            b = self.parts[0].read(n)
            if b:
                self.sent += len(b)
                if self.progress and time.time() - self.shown > 1:
                    self.shown = time.time()
                    self.progress(self.sent / self.size)
                return b
            self.parts.pop(0).close()
        return b""


def request(url, headers, data=None, method=None, timeout=120):
    if isinstance(data, Body):
        data.rewind()
        headers = {**headers, "Content-Length": str(len(data))}
        try:
            return _request(url, headers, data, method or "POST", timeout)
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError) or "timed out" in str(e.reason):
                raise LostError("интернет оборвался во время отправки") from e
            raise LostError(f"связь прервалась во время отправки ({e.reason})") from e
        except (ConnectionError, http.client.HTTPException) as e:                  # сервер закрыл связь, не ответив
            raise LostError("сервис закрыл связь, не ответив") from e
        finally:
            data.close()
    return _request(url, headers, data, method, timeout)


def poll(ask, emit, stopped):
    """Спросить о ходе разбора. Файл уже на сервере, поэтому обрыв связи — не повод бросать: пробуем ещё, до трёх минут."""
    for again in range(9):
        try:
            code, body = ask()
            if code < 500:
                return code, body
            why = f"сервис ответил ошибкой {code}"
        except ServiceError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as e:
            why = str(e)[:80]
        if not again:
            emit(f"  связь прервалась ({why}), файл уже отправлен, спрашиваю ещё раз")
        nap(min(30, 5 * (again + 1)), stopped)
    raise SentError("ответа не дождался, пропала связь с сервисом. Проверь файл ещё раз через несколько минут")


OFFLINE = "нет связи с сервисом"


def ask_twice(ask, emit, stopped, tries=4):
    """Сверка по отпечатку: связь с сервисом бывает рваной, поэтому пробуем несколько раз. Не вышло — это «нет связи», а не «нет в базе»."""
    for again in range(tries):
        try:
            return ask()
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError) as e:
            why = str(getattr(e, "reason", e))[:90]
        if again < tries - 1:
            emit(f"  сервис не ответил, пробую ещё раз ({why})")
            nap(2 * (again + 1), stopped)
    emit(f"  сервис так и не ответил: {why}")
    raise ServiceError(OFFLINE)


def _request(url, headers, data, method, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "ScanHub", **headers}, data=data, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read() or b"{}")
        except ValueError:
            body = {}
        return e.code, body


def multipart(fields, file_field, path, stopped=None, progress=None):
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    name = os.path.basename(path).replace('"', "_")
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{name}"\r\n'
                 f"Content-Type: application/octet-stream\r\n\r\n".encode())
    return Body(b"".join(parts), path, f"\r\n--{boundary}--\r\n".encode(), stopped, progress), f"multipart/form-data; boundary={boundary}"


# Отправка автоматическая и по кнопке идёт по одной: три сразу делят тот же интернет и вместе не успевают ничего.
_send = threading.Lock()
_first = {}                                                # файл → сколько проверок VirusTotal ещё могут его отправить
SLOW = 6 * 60                                              # остальным сервисам не шлём, если каждый займёт дольше
TOO_LONG = 45 * 60                                         # и в VirusTotal сам ScanHub не шлёт, если ждать дольше: пусть решает человек
_speed = {"bps": 0.0, "at": 0.0}
ANALYSIS = 80                                              # столько обычно идёт сам разбор на сервере, секунды


def speed():
    """Скорость отправки, байт в секунду, если её недавно измерили."""
    return _speed["bps"] if time.time() - _speed["at"] < 1800 else 0


def answers(engines):
    """Кто из антивирусов уже ответил — для живого окна."""
    live.tell(answers=[[str(n)[:40], str(c)[:24]] for n, c in list(engines)[:120]])


class sending:
    """Очередь на отправку: with sending(s) as progress: …"""

    def __init__(self, s, size=0):
        self.s, self.size, self.t0 = s, size, 0.0

    def __enter__(self):
        told, came = False, time.time()
        while not _send.acquire(timeout=0.5):
            if self.s.stopped and self.s.stopped():
                raise ServiceError("остановлено")
            if getattr(self.s, "auto", False) and time.time() - came > 1200:      # человек отправляет кнопкой что-то большое: проверку не держим
                raise ServiceError("интернет занят отправкой другого файла")
            if not told:
                told = True
                self.s.progress("жду очереди: сначала файл уходит в другой сервис")
                live.stage("turn")
        bps = speed()
        live.stage("send", pct=0, size=self.size, bps=0, **({"until": time.time() + self.size / bps, "after": ANALYSIS} if bps else {}))
        return self

    def __call__(self, share):
        self.t0 = self.t0 or time.time()
        sec = time.time() - self.t0
        left = sec / share * (1 - share) if share and sec > 40 else 0      # первые секунды скорость ещё скачет
        if left > TOO_LONG and getattr(self.s, "auto", False):
            _speed.update(bps=self.size * share / sec, at=time.time())
            raise ServiceError(f"интернет медленный, отправка заняла бы {ago(left)}. Файл можно отправить кнопкой")
        if share and sec > 6:
            live.tell(bps=self.size * share / sec, until=time.time() + sec / share * (1 - share), after=ANALYSIS)
        live.tell(pct=share)
        self.s.progress(f"{int(share * 100)}% · " + ("отправляю код программы" if getattr(self.s, "part", "") else "в базе нет, отправляю файл"))

    def done(self, body):
        sec = time.time() - body.t0
        if body.size > 2 << 20 and sec > 1:
            _speed.update(bps=body.size / sec, at=time.time())
        self.s.progress("файл отправлен, жду ответа")
        live.stage("wait", pct=None, until=time.time() + ANALYSIS, after=0, answers=[])

    def __exit__(self, *a):
        _send.release()


def worst(verdicts):
    order = ["threat", "suspicious", "error", "unknown", "clean"]
    return min(verdicts, key=order.index) if verdicts else "unknown"


LABELS = {"threat": "Опасно", "suspicious": "Подозрительно", "clean": "Чисто", "unknown": "Нет в базе",
          "error": "Ошибка"}
CODES = {"clean": 0, "threat": 1, "suspicious": 2, "error": 3, "unknown": 5}


# ---------------------------------------------------------------- VirusTotal

class VirusTotal:
    API = "https://www.virustotal.com/api/v3"
    _lock = threading.Lock()
    _calls = []          # бесплатный ключ: 4 запроса в минуту

    def __init__(self, key, emit, stopped, details=None):
        self.key, self.emit, self.stopped = key, emit, stopped
        self.details = details if details is not None else []

    def call(self, path, data=None, ctype=None, method=None):
        for attempt in range(4):
            with self._lock:
                now = time.time()
                self._calls[:] = [t for t in self._calls if now - t < 60]
                wait = 60 - (now - self._calls[0]) + 0.5 if len(self._calls) >= 4 else 0
            if wait > 0:
                self.emit(f"  лимит бесплатного ключа (4 запроса/мин) — жду {int(wait)} с…")
                nap(wait, self.stopped)
            if self.stopped():
                raise ServiceError("остановлено")
            with self._lock:
                self._calls.append(time.time())
            h = {"x-apikey": self.key, "accept": "application/json"}
            if ctype:
                h["Content-Type"] = ctype
            code, body = request(path if path.startswith("https://") else self.API + path, h, data, method, 600 if data else 120)
            if code == 429:
                self.emit("  VirusTotal: превышен лимит, жду минуту…")
                nap(61, self.stopped)
                continue
            if code == 401:
                raise ServiceError("неверный API-ключ VirusTotal (Настройки)")
            return code, body
        raise ServiceError("VirusTotal не отвечает из-за лимитов")

    def describe(self, attrs, sha, path=None, name=None):
        stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
        mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        total = sum(v for k, v in stats.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
        label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        results = attrs.get("last_analysis_results") or attrs.get("results") or {}
        names = [f"{e}: {r.get('result')}" for e, r in results.items()
                 if r.get("category") in ("malicious", "suspicious") and r.get("result")]
        v = "threat" if mal >= 3 else "suspicious" if mal or sus else "clean"
        self.emit(f"  {mal}/{total} антивирусов считают вредоносным" + (f", {sus} — подозрительным" if sus else "")
                  + (f" — {label}" if label else ""))
        for n in names[:12]:
            self.emit(f"    · {n}")
        if len(names) > 12:
            self.emit(f"    · …и ещё {len(names) - 12}")
        if sha:
            self.emit(f"  отчёт: https://www.virustotal.com/gui/file/{sha}")
        sig = attrs.get("signature_info") or {}
        self.details.append({
            "file": path, "name": name or (os.path.basename(path) if path else ""), "sha": sha, "verdict": v,
            "positives": mal, "suspicious": sus, "total": total, "label": label,
            "link": f"https://www.virustotal.com/gui/file/{sha}" if sha else None,
            "engines": sorted(({"e": e, "c": r.get("category") or "", "r": r.get("result") or ""} for e, r in results.items()),
                              key=lambda x: (["malicious", "suspicious"].index(x["c"]) if x["c"] in ("malicious", "suspicious") else 2, x["e"].lower())),
            "type": attrs.get("type_description"), "names": (attrs.get("names") or [])[:5],
            "first": attrs.get("first_submission_date"), "reputation": attrs.get("reputation"),
            "votes": attrs.get("total_votes"), "signer": sig.get("signers") or sig.get("subject"), "signed": sig.get("verified"),
            "product": sig.get("product"), "size": attrs.get("size")})
        return v

    def lookup(self, path):
        sha = sha256(path)
        self.emit(f"{os.path.basename(path)}  sha256 {sha}")
        code, body = self.call(f"/files/{sha}")
        if code == 404:
            self.emit("  нет в базе VirusTotal (файл там ещё никто не проверял)")
            self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": "unknown", "missing": True})
            return "unknown"
        if code != 200:
            raise ServiceError(f"VirusTotal ответил {code}: {body.get('error', {}).get('message', '')}")
        return self.describe(body["data"]["attributes"], sha, path)

    def wait_analysis(self, aid):
        for _ in range(60):
            code, body = poll(lambda: self.call(f"/analyses/{aid}"), self.emit, self.stopped)
            attrs = body.get("data", {}).get("attributes", {})
            answers((n, r.get("category") or "") for n, r in (attrs.get("results") or {}).items())
            if attrs.get("status") == "completed":
                return attrs, body.get("meta", {})
            self.emit(f"  анализ: {attrs.get('status', '…')}")
            nap(15, self.stopped)
        raise SentError("разбор идёт слишком долго. Проверь файл ещё раз через несколько минут")

    def upload(self, path):
        size = os.path.getsize(path)
        if size > VT_UPLOAD:
            raise ServiceError("файл больше 650 МБ, такие VirusTotal не принимает")
        self.emit(f"Загружаю {os.path.basename(path)} ({size // 1024} КБ) в VirusTotal…")
        for again in range(3):
            where = "/files"
            if size > MAX_UPLOAD:                          # большим файлам VirusTotal выдаёт отдельный одноразовый адрес
                code, body = self.call("/files/upload_url")
                where = body.get("data") if code == 200 else None
                u = urllib.parse.urlparse(str(where))          # для больших файлов это другой сервер: bigfiles.virustotal.com
                if u.scheme != "https" or not (u.hostname or "").endswith(".virustotal.com"):
                    raise ServiceError("VirusTotal не принял файл больше 32 МБ")
            try:
                with sending(self, size) as go:
                    data, ctype = multipart({}, "file", path, self.stopped, go)
                    code, body = self.call(where, data, ctype)
                    go.done(data)
                break
            except LostError:                              # долгую отправку по кнопке начинаем заново сами, продолжить с места сервис не умеет
                if again == 2 or getattr(self, "auto", False) or self.stopped():
                    raise
                self.emit("  связь прервалась, через 20 секунд отправлю заново")
                live.stage("turn", until=None)
                nap(20, self.stopped)
        _vt_done(getattr(self, "main", None) or path)
        if code != 200:
            raise ServiceError(f"загрузка не удалась ({code}): {body.get('error', {}).get('message', '')}")
        attrs, meta = self.wait_analysis(body["data"]["id"])
        return self.describe(attrs, (meta.get("file_info") or {}).get("sha256") or sha256(path), path)

    def url(self, link):
        self.emit(f"Ссылка: {link}")
        uid = base64.urlsafe_b64encode(link.encode()).decode().rstrip("=")
        code, body = self.call(f"/urls/{uid}")
        if code == 200:
            self.emit("  уже есть в базе:")
            return self.describe(body["data"]["attributes"], None, name=link) or "clean"
        data = urllib.parse.urlencode({"url": link}).encode()
        code, body = self.call("/urls", data, "application/x-www-form-urlencoded")
        if code != 200:
            raise ServiceError(f"VirusTotal ответил {code}")
        attrs, _ = self.wait_analysis(body["data"]["id"])
        self.emit(f"  отчёт: https://www.virustotal.com/gui/url/{uid}")
        return self.describe(attrs, None, name=link)


# ---------------------------------------------------------------- Filescan.io

FS_VERDICT = {"malicious": "threat", "likely_malicious": "threat", "suspicious": "suspicious",
              "benign": "clean", "no_threat": "clean", "informational": "clean", "unknown": "unknown"}


class Filescan:
    API = "https://www.filescan.io/api"

    def __init__(self, key, emit, stopped, details=None):
        self.key, self.emit, self.stopped = key, emit, stopped
        self.details = details if details is not None else []

    def call(self, path, data=None, ctype=None):
        h = {"X-Api-Key": self.key, "accept": "application/json"}
        if ctype:
            h["Content-Type"] = ctype
        code, body = request(self.API + path, h, data)
        if code in (401, 403):
            raise ServiceError("неверный API-ключ Filescan (Настройки)")
        if code == 429:
            raise ServiceError("Filescan: превышен лимит запросов, попробуй позже")
        return code, body

    def lookup(self, path):
        sha = sha256(path)
        self.emit(f"{os.path.basename(path)}  sha256 {sha}")
        code, body = self.call(f"/reputation/hash?sha256={sha}")
        if code == 404:
            self.emit("  нет в базе Filescan")
            self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": "unknown", "missing": True})
            return "unknown"
        if code != 200:
            raise ServiceError(f"Filescan ответил {code}")
        raw = str(body.get("overall_verdict") or "unknown").lower()
        v = FS_VERDICT.get(raw, "unknown")
        reps = body.get("filescan_reports") or []
        self.emit(f"  вердикт: {raw}" + (f" (отчётов: {len(reps)})" if reps else ""))
        link = None
        if reps:
            link = f"https://www.filescan.io/uploads/{reps[0].get('flow_id')}/reports/{reps[0].get('report_id')}/overview"
            self.emit(f"  отчёт: {link}")
        self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": v, "raw": raw,
                             "reports": len(reps), "link": link,
                             **({"missing": True} if v == "unknown" and not reps else {})})        # на незнакомый файл Filescan отвечает «unknown», а не 404
        return v

    def wait_flow(self, flow):
        for _ in range(80):
            if self.stopped():
                raise ServiceError("остановлено")
            code, body = poll(lambda: self.call(f"/scan/{flow}/report"), self.emit, self.stopped)
            if body.get("allFinished"):
                verdicts = []
                for rid, rep in (body.get("reports") or {}).items():
                    fv = rep.get("finalVerdict") or {}
                    raw = str(fv.get("verdict") or rep.get("verdict") or "unknown").lower()
                    verdicts.append(FS_VERDICT.get(raw, "unknown"))
                    self.emit(f"  вердикт: {raw}")
                self.emit(f"  отчёт: https://www.filescan.io/uploads/{flow}")
                self.details.append({"file": self._path, "name": os.path.basename(self._path or "") or self._path,
                                     "verdict": worst(verdicts), "raw": ", ".join(sorted(set(verdicts))),
                                     "link": f"https://www.filescan.io/uploads/{flow}"})
                return worst(verdicts)
            self.emit(f"  анализ: {body.get('state') or 'в очереди'}")
            nap(max(5, (body.get("pollPause") or 5000) / 1000), self.stopped)
        raise SentError("разбор идёт слишком долго. Проверь файл ещё раз через несколько минут")

    def upload(self, path):
        size = os.path.getsize(path)
        if size > 100 * 1024 * 1024:
            raise ServiceError("для этого сервиса файл слишком большой, предел 100 МБ")
        self.emit(f"Загружаю {os.path.basename(path)} ({size // 1024} КБ) в Filescan (приватно)…")
        self._path = path
        with sending(self, size) as go:
            data, ctype = multipart({"is_private": "true"}, "file", path, self.stopped, go)
            code, body = self.call("/scan/file", data, ctype)
            go.done(data)
        if code != 200 or "flow_id" not in body:
            raise ServiceError(f"загрузка не удалась ({code}): {body.get('detail', '')}")
        return self.wait_flow(body["flow_id"])

    def url(self, link):
        self.emit(f"Ссылка: {link}")
        self._path = link
        data, ctype = urllib.parse.urlencode({"url": link, "is_private": "true"}).encode(), \
            "application/x-www-form-urlencoded"
        code, body = self.call("/scan/url", data, ctype)
        if code != 200 or "flow_id" not in body:
            raise ServiceError(f"Filescan ответил {code}: {body.get('detail', '')}")
        return self.wait_flow(body["flow_id"])


# ---------------------------------------------------------------- MetaDefender Cloud (OPSWAT)

MD_CAT = {0: "undetected", 1: "malicious", 2: "suspicious", 3: "failure", 4: "malicious", 6: "malicious", 7: "type-unsupported",
          8: "malicious", 9: "type-unsupported", 10: "type-unsupported", 11: "failure", 12: "failure", 13: "type-unsupported",
          14: "failure", 15: "failure", 16: "timeout", 18: "malicious", 19: "type-unsupported", 22: "type-unsupported", 23: "type-unsupported"}


class MetaDefender:
    """~20–30 антивирусных движков OPSWAT."""
    API = "https://api.metadefender.com/v4"

    def __init__(self, key, emit, stopped, details=None):
        self.key, self.emit, self.stopped = key, emit, stopped
        self.details = details if details is not None else []

    def call(self, path, data=None, ctype=None):
        code, body = request(self.API + path, {"apikey": self.key, "accept": "application/json", **({"Content-Type": ctype} if ctype else {})},
                             data, timeout=600 if data else 120)
        if code in (401, 403):
            raise ServiceError("неверный API-ключ MetaDefender (Настройки)")
        if code == 429:
            raise ServiceError("MetaDefender: исчерпан лимит бесплатного ключа, попробуй позже")
        return code, body

    def lookup(self, path):
        sha = sha256(path)
        self.emit(f"{os.path.basename(path)}  sha256 {sha}")
        code, body = self.call(f"/hash/{sha}")
        if code == 404:
            self.emit("  нет в базе MetaDefender")
            self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": "unknown", "missing": True})
            return "unknown"
        if code != 200:
            raise ServiceError(f"MetaDefender ответил {code}: {(body.get('error') or {}).get('messages', [''])[0]}")
        return self.describe(body, sha, path)

    def upload(self, path):
        size = os.path.getsize(path)
        if size > BIG_UPLOAD:
            raise ServiceError("для этого сервиса файл слишком большой, предел 200 МБ")
        self.emit(f"Загружаю {os.path.basename(path)} ({size // 1024} КБ) в MetaDefender…")
        with sending(self, size) as go:
            data, ctype = multipart({}, "file", path, self.stopped, go)
            code, body = self.call("/file", data, ctype)
            go.done(data)
        if code != 200 or not body.get("data_id"):
            raise ServiceError(f"загрузка не удалась ({code}): {((body.get('error') or {}).get('messages') or [''])[0]}")
        for _ in range(60):
            nap(10, self.stopped)
            code, rep = poll(lambda: self.call(f"/file/{body['data_id']}"), self.emit, self.stopped)
            pct = (rep.get("scan_results") or {}).get("progress_percentage")
            answers((n, MD_CAT.get(d.get("scan_result_i"), "")) for n, d in ((rep.get("scan_results") or {}).get("scan_details") or {}).items())
            if code == 200 and pct == 100:
                return self.describe(rep, sha256(path), path)
            self.emit(f"  анализ: {pct or 0}%")
        raise SentError("разбор идёт слишком долго. Проверь файл ещё раз через несколько минут")

    def describe(self, body, sha, path):
        sr = body.get("scan_results") or {}
        engines = []
        for name, d in (sr.get("scan_details") or {}).items():
            c = MD_CAT.get(d.get("scan_result_i"), "failure")
            engines.append({"e": name, "c": c, "r": d.get("threat_found") or ""})
        mal = sum(1 for e in engines if e["c"] == "malicious")
        sus = sum(1 for e in engines if e["c"] == "suspicious")
        total = sr.get("total_avs") or len(engines)
        v = "threat" if mal >= 3 else "suspicious" if mal or sus else "clean"
        link = f"https://metadefender.com/results/hash/{sha}"
        self.emit(f"  {mal}/{total} движков считают вредоносным" + (f", {sus} — подозрительным" if sus else ""))
        for e in [e for e in engines if e["c"] in ("malicious", "suspicious")][:12]:
            self.emit(f"    · {e['e']}: {e['r']}")
        self.emit(f"  отчёт: {link}")
        engines.sort(key=lambda x: (["malicious", "suspicious"].index(x["c"]) if x["c"] in ("malicious", "suspicious") else 2, x["e"].lower()))
        self.details.append({"file": path, "name": (body.get("file_info") or {}).get("display_name") or os.path.basename(path), "sha": sha,
                             "verdict": v, "positives": mal, "suspicious": sus, "total": total, "engines": engines, "link": link,
                             "type": (body.get("file_info") or {}).get("file_type_description")})
        return v


# ---------------------------------------------------------------- Hybrid Analysis (CrowdStrike)

HA_VERDICT = {"malicious": "threat", "suspicious": "suspicious", "no specific threat": "clean", "whitelisted": "clean",
              "no verdict": "unknown"}


class HybridAnalysis:
    """Песочница CrowdStrike: что файл делал при запуске у них. Только поиск по хэшу — файл не отправляется."""
    API = "https://hybrid-analysis.com/api/v2"

    def __init__(self, key, emit, stopped, details=None):
        self.key, self.emit, self.stopped = key, emit, stopped
        self.details = details if details is not None else []

    def call(self, path):
        # бесплатный API требует именно такой User-Agent
        code, body = request(self.API + path, {"api-key": self.key, "accept": "application/json", "User-Agent": "Falcon Sandbox"}, timeout=20)
        if code in (401, 403):
            msg = body.get("message", "") if isinstance(body, dict) else ""
            raise ServiceError("неверный API-ключ Hybrid Analysis (Настройки)" + (f": {msg}" if msg else ""))
        if code == 429:
            raise ServiceError("Hybrid Analysis: превышен лимит запросов, попробуй позже")
        return code, body

    def lookup(self, path):
        sha = sha256(path)
        self.emit(f"{os.path.basename(path)}  sha256 {sha}")
        code, body = self.call(f"/overview/{sha}")
        if code == 200 and isinstance(body, dict) and (body.get("verdict") or body.get("sha256")):
            raw = str(body.get("verdict") or "no verdict").lower()
            score, family, multi = body.get("threat_score"), body.get("vx_family"), body.get("multiscan_result")
        else:
            code2, rep = self.call(f"/search/hash?hash={sha}")
            reps = rep if isinstance(rep, list) else (rep.get("reports") or []) if isinstance(rep, dict) else []
            if code2 != 200 or not reps:
                self.emit("  нет в базе Hybrid Analysis (файл в их песочнице никто не запускал)")
                self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": "unknown", "missing": True})
                return "unknown"
            order = ["malicious", "suspicious", "no specific threat", "whitelisted", "no verdict"]
            worst_rep = min(reps, key=lambda r: order.index(str(r.get("verdict") or "no verdict").lower())
                            if str(r.get("verdict") or "no verdict").lower() in order else 9)
            raw = str(worst_rep.get("verdict") or "no verdict").lower()
            score, family, multi = worst_rep.get("threat_score"), worst_rep.get("vx_family"), worst_rep.get("av_detect")
        v = HA_VERDICT.get(raw, "unknown")
        link = f"https://hybrid-analysis.com/sample/{sha}"
        runs, av = self._runs(body) if v in ("threat", "suspicious") and isinstance(body, dict) else ([], None)
        bad = [r for r in runs if r["v"] in ("threat", "suspicious")]
        # общая оценка у них — худшая за все годы. Последний запуск угрозы не увидел и антивирусы молчат: это повод насторожиться, а не «опасно»
        if v == "threat" and bad and runs[0]["v"] not in ("threat", "suspicious") and av and av["hits"] == 0 and av["total"] >= 10:
            v = "suspicious"
        self.emit(f"  вердикт песочницы: {raw}" + (f", оценка угрозы {score}/100" if score is not None else "")
                  + (f", семейство {family}" if family else "") + (f", антивирусы {multi}%" if multi else ""))
        if bad:
            self.emit(f"  запусков в песочнице: {len(runs)}, угрозу увидели: {len(bad)} ({', '.join(r['year'] for r in bad)}). Последний запуск: {runs[0]['year']}")
        if av:
            self.emit(f"  антивирусы сервиса: тревог {av['hits']} из {av['total']}")
        self.emit(f"  отчёт: {link}")
        self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": v, "raw": raw, "score": score,
                             "family": family, "multiscan": multi, "link": link, "runs": runs, "av": av})
        return v

    def _runs(self, body):
        """Из чего сложилась оценка: каждый запуск по отдельности (новые первыми) и антивирусы. Не ответили — просто не показываем."""
        runs = []
        ids = [x for x in body.get("reports") or [] if isinstance(x, str) and re.fullmatch(r"[0-9a-f]{24}", x)]
        if len(ids) <= 8:                                   # часть запусков показывать нельзя: вывод «последний чистый» был бы неверным
            for x in ids:
                rep = None
                for _ in range(2):
                    if self.stopped():
                        return [], None
                    try:
                        code, rep = self.call(f"/report/{x}/summary")
                        rep = rep if code == 200 and isinstance(rep, dict) else None
                        break
                    except (ServiceError, OSError, http.client.HTTPException):
                        time.sleep(1)
                if not rep or not rep.get("verdict"):
                    runs = []
                    break
                when = str(rep.get("analysis_start_time") or "")
                runs.append({"v": HA_VERDICT.get(str(rep["verdict"]).lower(), "unknown"), "year": when[:4], "when": when,
                             "os": str(rep.get("environment_description") or "")[:40], "score": rep.get("threat_score")})
            runs.sort(key=lambda r: r["when"], reverse=True)
        hits = total = 0
        for s in body.get("scanners") or []:
            if isinstance(s, dict) and isinstance(s.get("total"), int) and isinstance(s.get("positives"), int):
                hits, total = hits + s["positives"], total + s["total"]
        return runs, {"hits": hits, "total": total} if total else None


# ---------------------------------------------------------------- CIRCL hashlookup (известные чистые файлы)

class Circl:
    """База известных файлов CIRCL (NIST NSRL — файлы из дистрибутивов программ, сборки Windows и Linux). Ключ не нужен.
    Не ищет вирусы: подтверждает, что файл — оригинальный из известного дистрибутива. Это снимает ложные тревоги эвристик."""
    API = "https://hashlookup.circl.lu/lookup"

    def __init__(self, key, emit, stopped, details=None):
        self.emit, self.stopped = emit, stopped
        self.details = details if details is not None else []

    def lookup(self, path):
        h1, h2 = hashlib.sha1(), hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h1.update(chunk)
                h2.update(chunk)
        sha1, sha = h1.hexdigest(), h2.hexdigest()
        self.emit(f"{os.path.basename(path)}  sha1 {sha1}")
        body = None
        for alg, h in (("sha1", sha1), ("sha256", sha)):
            code, b = request(f"{self.API}/{alg}/{h}", {"accept": "application/json"}, timeout=30)
            if code == 200 and isinstance(b, dict) and b.get("SHA-1"):
                body = b
                break
            if code not in (200, 404):
                raise ServiceError(f"CIRCL ответил {code}")
        if not body:
            self.emit("  нет в базе известных файлов — это нормально для новых версий, игр и небольших программ")
            self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": "unknown", "missing": True})
            return "unknown"
        trust = body.get("hashlookup:trust", 50)
        bad = bool(body.get("KnownMalicious"))
        src = body.get("source") or ""
        prod = body.get("ProductName") or ""
        self.emit(f"  известный файл: {body.get('FileName') or ''}" + (f" · {prod}" if prod else "") + f" · база {src} · доверие {trust}/100"
                  + (" · есть отметка «вредоносный» — одна она ничего не доказывает" if bad else ""))
        # 2.6: отметка CIRCL — не приговор. По их же описанию совпадение само по себе не говорит, что файл вредный, а доверие выше 50
        # значит «файл встречается в нескольких обычных источниках». Раньше из-за одной такой отметки безобидный файл показывался как вирус.
        v = ("suspicious" if isinstance(trust, (int, float)) and trust < 50 else "unknown") if bad else "clean"
        self.details.append({"file": path, "name": os.path.basename(path), "sha": sha, "verdict": v, "known": True, "trust": trust,
                             "source": src, "product": str(prod), "malicious": bad,
                             "link": f"https://hashlookup.circl.lu/lookup/sha1/{sha1}"})
        return v


class Bazaar:
    """MalwareBazaar (abuse.ch): собрание настоящих вирусов. Файл там есть — весомая улика; нет — ничего не значит."""
    API = "https://mb-api.abuse.ch/api/v1/"

    def __init__(self, key, emit, stopped, details=None):
        self.key, self.emit, self.stopped = key, emit, stopped
        self.details = details if details is not None else []

    def lookup(self, path):
        sha, name = sha256(path), os.path.basename(path)
        self.emit(f"{name}  sha256 {sha}")
        code, b = request(self.API, {"Auth-Key": self.key, "accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
                          urllib.parse.urlencode({"query": "get_info", "hash": sha}).encode(), "POST", 25)
        b = b if isinstance(b, dict) else {}
        said = str(b.get("query_status") or "")
        if code in (401, 403) or "auth" in said:
            raise ServiceError("неверный ключ MalwareBazaar (Настройки)")
        if code == 429:
            raise ServiceError("MalwareBazaar: на сегодня запросы закончились")
        if said in ("hash_not_found", "no_results"):
            self.emit("  среди известных вирусов такого файла нет")
            self.details.append({"file": path, "name": name, "sha": sha, "verdict": "unknown", "missing": True})
            return "unknown"
        rows = b.get("data")
        d = rows[0] if said == "ok" and isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
        if not d or str(d.get("sha256_hash") or "").lower() != sha:
            raise ServiceError(f"MalwareBazaar ответил непонятно ({said[:40] or code})")
        family, tags = str(d.get("signature") or "")[:60], [str(t)[:30] for t in d.get("tags") or [] if t][:8]
        self.emit("  этот файл есть в базе вирусов" + (f", имя вируса: {family}" if family else ""))
        link = f"https://bazaar.abuse.ch/sample/{sha}/"
        self.emit(f"  запись: {link}")
        self.details.append({"file": path, "name": name, "sha": sha, "verdict": "threat", "family": family, "tags": tags,
                             "first_seen": str(d.get("first_seen") or "")[:10], "link": link})
        return "threat"


SERVICES = {"virustotal": VirusTotal, "filescan": Filescan, "metadefender": MetaDefender, "hybrid": HybridAnalysis, "circl": Circl, "bazaar": Bazaar}


def ago(sec):
    return f"около {round(sec / 60)} мин" if sec < 90 * 60 else f"около {round(sec / 3600)} ч"


def _vt_done(path):
    _first.pop(os.path.normcase(path), None)


def _turn(service, path, stopped):
    """Автоматическая отправка: первым идёт VirusTotal (там антивирусов больше всего). Если интернет медленный,
    остальным не шлём: проверка растянулась бы на часы ради тех же антивирусов."""
    if service == "virustotal":
        return
    live.stage("turn")
    nap(2, stopped)                                        # VirusTotal из той же проверки успевает заявить о себе
    end = time.time() + 3 * 3600
    slow = lambda: speed() and os.path.getsize(path) / speed() > SLOW
    while os.path.normcase(path) in _first and time.time() < end and not slow():      # уже ясно, что не отправим, — не ждём зря
        nap(1, stopped)
    bps = speed()
    if bps and os.path.getsize(path) / bps > SLOW:
        raise ServiceError("интернет медленный, сюда файл не отправляю")


def _code(s, service, target, asar, stopped):
    """Отправить не всю программу, а её собственный код: 238 МБ превращаются в 9. → вердикт или None, если кода не вышло."""
    s.main, s.part = target, "code"
    if service != "virustotal":
        live.stage("turn")
        nap(2, stopped)
        end = time.time() + 1200                           # код маленький, поэтому идёт во все сервисы: сначала VirusTotal, потом сюда
        while os.path.normcase(target) in _first and time.time() < end:
            nap(1, stopped)
    d = tempfile.mkdtemp(prefix="scanhub_code_")
    try:
        live.stage("pack")
        s.progress("собираю код программы")
        f = os.path.join(d, os.path.splitext(os.path.basename(target))[0][:80] + "-code.zip")
        try:
            kept = []
            n = appcode.pack(asar, f, stopped, kept)
        except (ValueError, OSError) as e:
            s.emit(f"  код программы собрать не вышло: {e}")
            return None
        s.emit(f"  Программа на Electron: сам файл — это браузер, её код лежит рядом. Отправляю только код: файлов {n}, {os.path.getsize(f) / 2 ** 20:.1f} МБ вместо "
               f"{os.path.getsize(target) / 2 ** 20:.0f} МБ.")
        if kept:
            s.emit(f"  Не отправляю файлы, похожие на ключи и пароли, их никто не проверит: {', '.join(kept[:8])}" + (f" и ещё {len(kept) - 8}" if len(kept) > 8 else ""))
        had = len(s.details)
        v = s.lookup(f)                                    # этот же код могли проверить раньше
        if s.details[-1].get("missing"):
            del s.details[had:]
            s.auto = True
            try:
                v = s.upload(f)
            except LostError as e:                         # код маленький: одну попытку можно и повторить
                s.emit(f"  {e}, через 20 секунд отправлю заново")
                nap(20, stopped)
                v = s.upload(f)
        s.details[-1].update(file=target, name=os.path.basename(target), part="code", part_size=os.path.getsize(f), kept=kept[:8])
        return v
    except InterruptedError as e:
        raise ServiceError("остановлено") from e
    finally:
        shutil.rmtree(d, ignore_errors=True)
        s.part = ""


FEW_AVS = 10                                               # у MetaDefender бывает старая запись, где файл смотрели 2 антивируса из 20


def _refresh(s, old, target, v, emit, stopped):
    """В базе только старый ответ пары антивирусов: отправить файл и получить свежий. Не вышло — остаётся старый, с пояснением."""
    emit(f"  это старая запись: файл тогда смотрели всего {old['total']} из двух десятков антивирусов. Отправляю его на новую проверку.")
    s.progress("в базе старый ответ, отправлю файл")
    try:
        _turn("metadefender", target, stopped)
        s.auto = True
        new = s.upload(target)
    except (ServiceError, OSError) as e:
        emit(f"  новой проверки не вышло: {e}")
        old["old_only"] = str(e)[:200]
        return v
    if (s.details[-1].get("total") or 0) < old["total"]:
        s.details.pop()
        return v
    s.details.remove(old)
    s.details[-1].update(sent=True, refreshed=True)
    return new


def run(service, action, key, target, emit, stopped, limit=None, details=None, send_missing=False, progress=None):
    """Выполнить действие сервиса; вернуть (код, [вердикт, подпись]). details — сюда складываются подробности по файлам."""
    s = SERVICES[service](key, emit, stopped, details)
    s.progress = progress or (lambda t: None)
    try:
        if service == "virustotal" and action == "lookup" and send_missing and os.path.isfile(target):
            _first[os.path.normcase(target)] = True
        if action == "lookup":
            files, rest = files_for(target, limit or (8 if service == "virustotal" else 20))
            if service == "virustotal" and len(files) > 4:
                emit(f"Файлов: {len(files)} — с бесплатным ключом это займёт около {(len(files) + 3) // 4} мин (4 запроса в минуту).")
            if not files:
                emit("В папке нет исполняемых файлов, скриптов или архивов — проверять нечего.")
                return 0, ["clean", "Нечего проверять"]
            if len(files) > 1 or rest:
                emit(f"Проверяю {len(files)} главных файлов: сначала программы и скрипты, потом библиотеки"
                     + (f" (ещё {rest} пропущено — бесплатный ключ VirusTotal даёт 4 запроса в минуту)" if rest and service == "virustotal"
                        else f" (ещё {rest} пропущено)" if rest else "") + ". Отправляются только хэши.\n")
            verdicts, lost = [], ""
            if os.path.isdir(target):
                live.tell(count=len(files))
            for i, p in enumerate(files, 1):
                live.tell(done=i - 1)
                if stopped():
                    break
                if len(files) > 1:
                    emit(f"[{i}/{len(files)}]")
                try:
                    had = len(s.details)

                    def look():
                        del s.details[had:]
                        return s.lookup(p)
                    verdicts.append(ask_twice(look, emit, stopped))
                except OSError as e:
                    lost = "файл не прочитать"
                    emit(f"  не прочитать файл: {e}")
            if lost and not verdicts:
                raise ServiceError(lost)
            v = worst(verdicts)
            last = s.details[-1] if s.details else {}
            if service == "metadefender" and files == [target] and not last.get("missing") and 0 < (last.get("total") or 0) < FEW_AVS:
                last["few"] = True
                if send_missing and not stopped() and os.path.splitext(target)[1].lower() in AUTO_UPLOAD:
                    v = _refresh(s, last, target, v, emit, stopped)
            miss = s.details[-1] if s.details and s.details[-1].get("missing") else None
            if send_missing and miss and files == [target] and hasattr(s, "upload") and not stopped():
                if os.path.splitext(target)[1].lower() not in AUTO_UPLOAD:
                    emit("  сам не отправляю: в документах и архивах бывает личное. Отправить можно кнопкой.")
                else:
                    try:
                        s.progress("в базе нет, отправлю файл")
                        size, asar = os.path.getsize(target), appcode.find(target)
                        got = _code(s, service, target, asar, stopped) if asar and size > MAX_UPLOAD else None
                        if got:
                            v = got
                            s.details.remove(miss)
                            s.details[-1]["whole_missing"] = True
                        if not got or service == "virustotal" and speed() and size / speed() < SLOW and size <= VT_UPLOAD:
                            _turn(service, target, stopped)
                            s.auto = True
                            v2 = s.upload(target)
                            v = worst([v, v2]) if got else v2
                            if miss in s.details:
                                s.details.remove(miss)
                            for d in s.details:
                                d.pop("whole_missing", None)
                            s.details[-1]["sent"] = True
                    except (ServiceError, OSError) as e:      # отправить не вышло — это по-прежнему «нет в базе», а не сбой сверки
                        sent = isinstance(e, SentError)
                        emit(f"  файл отправлен, но {e}" if sent else f"  отправить файл не получилось: {e}")
                        miss.update(send_error=str(e)[:200], no_answer=sent)
                    if speed():                            # честное время для кнопки «отправить целиком»
                        s.details[-1]["whole_sec"] = round(os.path.getsize(target) / speed())
            if len(verdicts) > 1:
                emit(f"\nИтог по {len(verdicts)} файлам: " + ", ".join(
                    f"{LABELS[k].lower()} — {verdicts.count(k)}" for k in LABELS if verdicts.count(k)))
        elif action == "upload":
            if not os.path.isfile(target):
                raise ServiceError("загружать можно только отдельный файл")
            v = s.upload(target)
        elif action == "url":
            v = s.url(target)
        else:
            raise ServiceError(f"неизвестное действие {action}")
        if service == "circl" and v == "clean":          # CIRCL не «чисто», а «файл известный» — он не ищет вирусы
            return CODES[v], [v, "Известный файл"]
        if service == "circl" and v == "unknown" and any(d.get("malicious") for d in s.details):
            return CODES[v], [v, "Известный файл, есть отметка"]
        if v == "clean" and s.details and s.details[-1].get("whole_missing"):      # сам файл антивирусы не видели
            return CODES[v], [v, "Код программы чист"]
        if v == "unknown" and s.details and not s.details[-1].get("missing") and service in ("filescan", "hybrid"):
            return CODES[v], [v, "Вывода нет"]             # файл разобрали, но ни опасным, ни безопасным не назвали
        return CODES[v], [v, LABELS[v]]
    except ServiceError as e:
        emit(f"[{service}] {e}")
        return 3, ["error", str(e)[:60]]
    finally:
        if service == "virustotal":
            _vt_done(target)
