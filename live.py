"""Что сканер делает прямо сейчас: события для живого окна, «портрет» файла и сколько ещё осталось.

События пишет сам сканер через tell(): их видит только та проверка, в чьём потоке он работает.
Ничего выдуманного: если сканер молчит, окно показывает спокойное движение, а время считается по прошлым проверкам."""
import contextvars
import math
import os
import time

_now = contextvars.ContextVar("scanhub_live", default=None)


def use(box):
    """Дальше в этом потоке tell() пишет сюда."""
    _now.set(box)
    return box


def tell(**kw):
    box = _now.get()
    if box is not None:
        box.update(kw)


def stage(name, /, **kw):
    """Новый этап: name — код этапа для окна, начало этапа запоминаем."""
    box = _now.get()
    if box is not None and box.get("stage") != name:
        box["stage_at"] = time.time()
        box["been"] = (box.get("been") or [])[-40:] + [name]
        if box.get("stage") == "turn":                      # ожидание очереди — не работа сканера
            box["paused"] = box.get("paused", 0) + time.time() - box.get("turn_at", time.time())
        if name == "turn":
            box["turn_at"] = time.time()
        kw = {"until": None, "after": 0, **kw}              # прогноз прошлого этапа к новому не относится
    tell(stage=name, **kw)


# ------------------------------------------------------------------ портрет файла

COLS, ROWS = 64, 24


def portrait(path):
    """Из чего состоит файл: 64×24 клеток, в каждой — вид куска (0 пусто, 1 текст, 2 код и данные, 3 сжатое или зашифрованное) и плотность.
    → строка из двух знаков на клетку. Читаем понемногу из каждого места, поэтому и на гигабайте это доли секунды."""
    n = COLS * ROWS
    size = os.path.getsize(path)
    out = []
    with open(path, "rb", buffering=0) as f:
        for i in range(n):
            f.seek(max(0, min(size * i // n, size - 256)))      # кусок всегда 256 байт: по нескольким байтам код не отличить от сжатого
            b = f.read(256)
            if not b or not any(b):
                out.append("00")
                continue
            seen = [0] * 256
            for x in b:
                seen[x] += 1
            ent = -sum(c / len(b) * math.log2(c / len(b)) for c in seen if c) / 8
            text = sum(len(c.encode()) for c in b.decode("utf-8", "ignore") if c.isprintable() or c in "\t\r\n")      # и русский текст тоже
            kind = 1 if text > len(b) * 0.88 else 3 if ent > 0.86 else 2
            out.append(f"{kind}{min(9, int(ent * 9.99))}")
    return "".join(out)


# ------------------------------------------------------------------ сколько осталось

# пока своих замеров нет: секунды на запуск и секунды на мегабайт
FIRST = {"defender": (2, 0.01), "signature": (8, 0.02), "yara": (6, 0.03), "circl": (6, 0.03), "hybrid": (6, 0.03), "clamav": (25, 0.5),
         "atomscan": (8, 0.05), "polygon": (15, 0.25), "sandbox": (100, 0.05), "virustotal": (8, 0.03), "filescan": (8, 0.03), "metadefender": (8, 0.03),
         "bazaar": (5, 0.03), "die": (2, 0.05)}
MB = 1 << 20


def expect(tool, size, history):
    """Сколько обычно длится такая проверка, секунды: по своим прошлым замерам на файлах похожего размера, а без них — по первому приближению."""
    base, per = FIRST.get(tool, (20, 0.1))
    guess = lambda s: base + per * s / MB                   # noqa: E731
    near = []
    for h in history:
        sec, was = h.get("sec"), h.get("size")
        if h.get("tool") != tool or not sec or was is None or h.get("sent") or (h.get("verdict") or ["error"])[0] == "error":
            continue
        far = abs(math.log2((was + MB) / (size + MB)))
        if far < 3:
            near.append((far, sec * guess(size) / guess(was)))
    if not near:
        return guess(size)
    near = sorted(near)[:5]                                 # ближайшие по размеру, из них — середина
    return sorted(s for _, s in near)[len(near) // 2]


def left(job, now=None):
    """Сколько секунд осталось этой проверке; None — неизвестно. Настоящий ход (отправка, прогон) важнее опыта прошлых проверок."""
    now = now or time.time()
    box = job.get("live") or {}
    if box.get("stage") == "turn":                          # ждёт, пока интернет освободит другой сервис
        return None
    if box.get("until"):                                    # сканер сам знает, когда закончит этот шаг
        return max(0, box["until"] - now) + box.get("after", 0)
    if not job.get("expect"):
        return None
    gone = max(0, now - job.get("t0", now) - box.get("paused", 0))
    rest = job["expect"] - gone
    if rest > max(2.0, job["expect"] * 0.08):
        return rest
    if gone > job["expect"] * 2 + 10:                       # прогноз не сбылся: честнее показать, сколько уже идёт
        return None
    return max(2.0, job["expect"] * 0.08 / (1 + max(0, gone / job["expect"] - 0.92) * 4))      # дольше обычного: показываем «почти готово», а не ноль
