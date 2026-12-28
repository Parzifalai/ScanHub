// ============================================================ 2.6.1: живое окно сканера
// Нажал на строку сканера — видишь его работу. Герой каждой сцены — «портрет» проверяемого файла: каждая клетка — настоящий кусок
// этого файла (пусто, текст, код, сжатое). Движение идёт от событий сервера (job.live): доля отправленного, ответившие антивирусы,
// поступки программы на «Полигоне». Где сканер молчит — ровное движение без выдуманных чисел.
// Рисуем на одном canvas, 30 кадров в секунду и только пока окно открыто и видно; закончил сканер — рисование останавливается.
const STG = {ice: "207,224,255", steel: "104,134,214", ink: "14,24,54", ok: "52,201,138", warn: "242,169,59", bad: "240,86,106", mute: "120,136,184"};
const TONE = {clean: "ok", threat: "bad", suspicious: "warn"};
const rgba = (c, a) => `rgba(${STG[c] || c},${Math.max(0, Math.min(1, a))})`;
const clamp01 = x => Math.max(0, Math.min(1, x));
const lerp = (a, b, k) => a + (b - a) * k;
const smooth = x => { x = clamp01(x); return x * x * (3 - 2 * x) };
const rnd = n => { const x = Math.sin(n * 127.1 + 11.7) * 43758.5453; return x - Math.floor(x) };      // одинаковая «случайность» для каждой клетки
const PCOLS = 64, PROWS = 24;
const PORTRAIT = {};                                     // id проверяемого файла → клетки

// ---------- сколько осталось: сервер прислал число секунд, дальше отсчитываем сами
function leftOf(j){
  if (!j || j.status !== "running" || j.left == null) return null;
  return Math.max(0, j.left - (Date.now() - (j.left_at || Date.now())) / 1000);
}
function leftText(sec, long, more){
  if (sec == null || more && sec < 3) return "";
  if (sec < 3) return "вот-вот закончит";
  const s = sec < 20 ? Math.ceil(sec) : sec <= 55 ? Math.ceil(sec / 5) * 5 : 0;
  const t = s ? `${s} с` : sec < 5400 ? `${Math.max(1, Math.round(sec / 60))} мин` : `${Math.floor(Math.round(sec / 60) / 60)} ч ${Math.round(sec / 60) % 60} мин`;
  return (more ? "осталось не меньше " : long ? "осталось примерно " : "осталось ~") + t;
}
const isBg = r => !!r.bg && r.status === "running";
function leftAll(rows){                                  // сканеры идут одновременно: общее время — у самого долгого
  const L = rows.filter(r => r.status === "running" && !isBg(r)).map(leftOf).filter(x => x != null);
  return L.length ? Math.max(...L) : null;
}

// ---------- что происходит, словами: этапы сканера по порядку и фраза для текущего
const mb = b => b > 1048576 ? `${(b / 1048576).toFixed(b > 104857600 ? 0 : 1)} МБ` : `${b > 0 ? Math.max(1, Math.round(b / 1024)) : 0} КБ`;
const CLOUD = [["hash", "Снять отпечаток"], ["ask", "Спросить базу"]];
const SEND = [["pack", "Собрать код программы"], ["send", "Отправить"], ["wait", "Дождаться ответов"]];
const STEPS = {
  defender: [["look", "Проверка файла"]],
  signature: [["look", "Проверка подписи"]],
  yara: [["load", "Загрузить правила"], ["look", "Примерить к файлу"]],
  clamav: [["base", "Загрузить базы вирусов"], ["look", "Сверить файл с базами"]],
  atomscan: [["rules", "Освежить правила"], ["look", "Разобрать файл и дать оценку"]],
  polygon: [["passport", "Осмотреть файл"], ["unpack", "Достать содержимое"], ["code", "Прочитать код программы"], ["run", "Запустить на поддельном компьютере"], ["judge", "Разобрать поступки"]],
  sandbox: [["passport", "Осмотреть файл"], ["open", "Открыть чистую Windows"], ["prepare", "Разложить приманки"], ["run", "Запустить и следить"], ["judge", "Сравнить до и после"]],
  circl: CLOUD, hybrid: CLOUD, bazaar: CLOUD, die: [["look", "Узнать, из чего собран файл"]],
};
function stepsOf(j){
  const been = j.live?.been || [], all = STEPS[j.tool] || (["virustotal", "metadefender", "filescan"].includes(j.tool) ? [...CLOUD, ...SEND] : []);
  const opt = new Set(["pack", "send", "wait", "unpack", "code", "run", "judge"]);        // эти бывают не всегда: показываем, если дошло
  const run = j.status === "running", cur = j.live?.stage;
  return all.filter(([k]) => been.includes(k) || !opt.has(k) || run && (j.tool === "polygon" || j.tool === "sandbox") && (k === "run" || k === "judge"))
    .map(([k, t]) => ({k, t, on: run && k === cur, was: been.includes(k) && !(k === cur && (run || j.verdict?.[0] === "error"))}));
}
const NOW = {
  start: () => "Готовлюсь к проверке",
  hash: l => `Снимаю отпечаток файла${l.pct ? `: ${Math.round(l.pct * 100)}%` : ""}`,
  ask: () => "Спрашиваю, видел ли кто-нибудь такой файл",
  turn: () => "Жду своей очереди: сначала файл уходит в другой сервис",
  pack: () => "Собираю код программы в небольшой архив",
  send: l => `Отправлено ${mb((l.size || 0) * (l.pct || 0))} из ${mb(l.size || 0)}${l.bps ? `, скорость ${mb(l.bps)} в секунду` : ""}`,
  wait: l => l.answers?.length ? `Ответили антивирусы: ${l.answers.length}` : "Файл на месте, антивирусы начинают проверку",
  base: l => `Загружаю базы вирусов${l.pct ? `: ${Math.round(l.pct * 100)}%` : ""}`,
  load: () => "Загружаю правила",
  rules: () => "Проверяю, свежие ли правила",
  passport: () => "Осматриваю файл: подпись, устройство, знакомые куски кода",
  unpack: () => "Открываю и смотрю, что внутри",
  code: () => "Читаю код самой программы",
  get: () => "Скачиваю эмулятор, это нужно один раз",
  open: () => "Открываю чистую Windows в отдельном окне",
  prepare: l => l.copy != null ? `Копирую программу в Sandbox: ${Math.round(l.copy * 100)}%` : "Раскладываю ненастоящие документы, пароли и кошельки",
  close: () => "Закрываю Sandbox, всё внутри стирается",
  judge: () => "Программа закончила, разбираю её поступки",
  run: l => l.limit ? (l.alive ? `Файл работает в Sandbox, процессов: ${l.alive}` : "Файл закончил работу, жду, не проснётся ли он") : l.calls ? `Программа работает: обращений к Windows ${l.calls.toLocaleString(LOC)}` : "Запускаю программу на поддельном компьютере",
};
const LOOK = {
  defender: "Сверяю файл с базами Microsoft", signature: "Проверяю, кто выпустил файл и не меняли ли его после этого",
  yara: "Примеряю к файлу приметы известных вирусов", clamav: "Сверяю файл с базами вирусов. ClamAV разбирает его целиком, поэтому долго",
  atomscan: "Разбираю устройство файла: ИИ решает, похож ли он на вирус",
  die: "Разбираю файл по слоям: чем собран и не спрятан ли код",
};
function nowText(j){
  if (j.status !== "running") return "";
  const l = j.live || {};
  return l.stage === "look" ? LOOK[j.tool] || "Проверяю" : (NOW[l.stage] || NOW.start)(l);
}
const ACT = {open: "открывает файл", read: "читает файл", write: "пишет в файл", write_open: "открывает на запись", delete: "удаляет файл", rename: "переименовывает файл",
  mkdir: "создаёт папку", encrypt: "шифрует данные", raw_disk: "лезет на диск напрямую", patch_dll: "меняет системную библиотеку", reg_set: "пишет в реестр", reg_del: "удаляет из реестра",
  reg_probe: "смотрит реестр", net: "выходит в сеть", net_send: "отправляет данные", socket: "открывает соединение", http: "обращается к сайту", dns: "ищет адрес сайта",
  download: "скачивает файл", leak: "выносит данные", run: "запускает программу", runas: "просит права администратора", open_process: "открывает чужую программу",
  kill_process: "закрывает программу", list_processes: "смотрит, что запущено", remote_write: "пишет в чужую программу", remote_thread: "запускает код в чужой программе",
  remote_alloc: "занимает память чужой программы", remote_context: "подменяет ход чужой программы", service_new: "создаёт службу", service_start: "запускает службу",
  service_open: "смотрит службу", service_cfg: "меняет службу", service_ctl: "управляет службой", service_path: "меняет службу", load_driver: "загружает драйвер",
  reboot: "перезагружает компьютер", critical: "защищает себя от закрытия", keys: "следит за клавишами", typed: "читает набранное", hook: "ставит перехват",
  clip_get: "читает буфер обмена", clip_set: "меняет буфер обмена", screenshot: "снимает экран", bitblt: "копирует картинку экрана", click: "нажимает кнопку",
  message: "показывает окно", dpapi: "расшифровывает пароли", sleep: "ждёт", disk_full: "забивает диск"};

// ============================================================ сцены
// g — холст, W×H — размер, t — секунды, S — состояние: S.l — события, S.k — насколько сцена «успокоилась» после итога (0…1), S.c — цвет итога
const Scenes = {};
const cellA = c => 0.13 + c.d * 0.055;
// одна клетка портрета: пустое — точка, текст — чёрточка, код — квадрат, сжатое — светлый полный квадрат
function cell(g, c, x, y, s, a = 1, col = "ice"){
  const al = cellA(c) * a;
  if (al < 0.02) return;
  g.fillStyle = rgba(col, al);
  if (c.k === 0) g.fillRect(x + s * .38, y + s * .38, s * .24, s * .24);
  else if (c.k === 1) g.fillRect(x + s * .08, y + s * .34, s * (.35 + c.d * .055), s * .3);
  else { const p = c.k === 3 ? .04 : .14; g.fillRect(x + s * p, y + s * p, s * (1 - 2 * p), s * (1 - 2 * p)) }
}
// портрет целиком; f(i, c, col, row) → {a, dx, dy, col} меняет отдельные клетки
function sheet(g, S, x, y, s, f, cols = 48, rows = 24){
  for (let r = 0; r < rows; r++) for (let q = 0; q < cols; q++) {
    const i = r * PCOLS + Math.floor(q * PCOLS / cols), c = S.P[i], m = f ? f(r * cols + q, c, q, r) : null;
    if (m === 0) continue;
    cell(g, c, x + q * s + (m?.dx || 0), y + r * s + (m?.dy || 0), s, m?.a ?? 1, m?.col || "ice");
  }
}
function line(g, pts, col, a, w = 1){
  g.strokeStyle = rgba(col, a); g.lineWidth = w; g.beginPath();
  pts.forEach((p, i) => i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])); g.stroke();
}
function text(g, s, x, y, a = .8, size = 12.5, col = "ice", al = "left", w = 400){
  g.font = `${w} ${size}px Bahnschrift,"DIN Alternate","Segoe UI",sans-serif`; g.textAlign = al; g.textBaseline = "middle";
  g.fillStyle = rgba(col, a); g.fillText(s, x, y);
}
function glow(g, x, y, r, col, a){
  if (a <= .01) return;
  const q = g.createRadialGradient(x, y, 0, x, y, r); q.addColorStop(0, rgba(col, a)); q.addColorStop(1, rgba(col, 0));
  g.fillStyle = q; g.fillRect(x - r, y - r, r * 2, r * 2);
}
const bez = (a, b, c, p) => [lerp(lerp(a[0], b[0], p), lerp(b[0], c[0], p), p), lerp(lerp(a[1], b[1], p), lerp(b[1], c[1], p), p)];

// ---------- Defender: щит из сот. Файл проходит сквозь него клетка за клеткой, в конце встаёт под его защиту
Scenes.defender = (g, W, H, t, S) => {
  const cx = W / 2, cy = H / 2 + 34, s = Math.min(7, H / 62), w = 28 * s, h = 24 * s, go = (t * .30) % 1, SH = H * .42, SW = SH * .90;
  const inside = (nx, ny) => ny > -.80 + .10 * Math.abs(nx) && Math.abs(nx) < (ny < .05 ? .97 : .97 * Math.pow(Math.max(0, 1 - ((ny - .05) / .95) ** 2), .62));
  glow(g, cx, cy, SH * 1.5, S.c, .12 + .12 * S.k);
  for (let r = -11; r <= 11; r++) for (let q = -11; q <= 11; q++) {
    const a = 11.5, hx = cx + (q + (r & 1 ? .5 : 0)) * a * 1.83, hy = cy + r * a * 1.58, nx = (hx - cx) / SW, ny = (hy - cy) / SH;
    if (!inside(nx, ny)) continue;
    const edge = !inside(nx * 1.13, ny * 1.10), hit = S.k ? 0 : Math.max(0, 1 - Math.abs(nx - (go * 3.4 - 1.7)) * 2.6) * Math.max(0, 1 - Math.abs(ny) * 1.1), c = S.k ? S.c : "steel";
    g.beginPath(); for (let k = 0; k < 6; k++) { const u = Math.PI / 3 * k + Math.PI / 6; g.lineTo(hx + Math.cos(u) * (a - 1), hy + Math.sin(u) * (a - 1)) } g.closePath();
    g.fillStyle = rgba(hit > .1 ? "ice" : c, .05 + (edge ? .30 : 0) + hit * .35 + S.k * .05); g.fill(); g.strokeStyle = rgba(c, .30 + (edge ? .5 : 0) + hit * .4); g.lineWidth = 1; g.stroke();
  }
  sheet(g, S, cx - w / 2, cy - h / 2 - 6, s, (i, c, q, r) => {
    const lag = (1 - q / 28) * .30 + rnd(r + 3) * .06, p = smooth((go * 1.36 - lag)), from = -W * .36, to = W * .36, dx = S.k ? 0 : lerp(from, to, p), way = Math.sin(p * Math.PI);
    return {dx, dy: S.k ? 0 : way * (11.5 - r) * s * .25, a: S.k ? 1.25 : (.35 + way) * Math.min(1, go * 9, (1 - go) * 9), col: S.k ? S.c : "ice"};
  }, 28, 24);
};

// ---------- ClamAV: картотека. Ящики заполняются по мере загрузки баз, потом один за другим сверяются с файлом
Scenes.clamav = (g, W, H, t, S) => {
  const L = S.l, base = L.stage === "base" ? S.ease("base", L.pct || 0, 3) : 1, x0 = W * .44, y0 = 96, cw = (W * .95 - x0) / 20, ch = (H - y0 - 34) / 9;
  const row = S.k ? -1 : L.stage === "look" ? Math.floor(t * 1.7) % 24 : -1, s = Math.min(8.4, W * .36 / 48), py = H / 2 + 26 - 12 * s, px = W * .045;
  let hot = [];
  for (let r = 0; r < 9; r++) for (let q = 0; q < 20; q++) {
    const i = q * 9 + r, full = clamp01(base * 180 - i), x = x0 + q * cw, y = y0 + r * ch, beat = Math.floor(t * 1.7), open = L.stage === "look" && !S.k && rnd(i * 7 + beat * 13) > .965;
    const out = open ? Math.sin(((t * 1.7) % 1) * Math.PI) : 0;
    if (open) hot.push([x + cw / 2 - out * 5, y + ch / 2, out]);
    g.fillStyle = rgba("steel", .06 + full * .20 + out * .4); g.fillRect(x + 1.5 - out * 5, y + 1.5, cw - 3, ch - 3);
    g.fillStyle = rgba(S.k ? S.c : "ice", (.12 + out) * full + S.k * .28); g.fillRect(x + cw * .32 - out * 5, y + ch * .52, cw * .36, 2);
    if (full > .5) for (let k = 0; k < 4; k++) { g.fillStyle = rgba("ice", (.05 + rnd(i * 5 + k) * .22) * full + out * .3); g.fillRect(x + 5 + k * (cw - 10) / 4 - out * 5, y + ch * .2, (cw - 10) / 5, ch * .18) }
  }
  sheet(g, S, px, py, s, (i, c, q, r) => ({a: L.stage === "base" && !S.k ? .45 : r === row ? 2.2 : 1, col: S.k ? S.c : "ice"}));
  if (row >= 0) {
    const y = py + (row + .5) * s, x = px + 48 * s + 6;
    for (const [hx, hy, o] of hot) { g.strokeStyle = rgba("ice", o * .55); g.lineWidth = 1; g.beginPath(); g.moveTo(x, y); g.bezierCurveTo(x + 50, y, hx - 70, hy, hx - 10, hy); g.stroke() }
  }
};

// ---------- YARA: трафареты. Пластина с прорезями ложится на файл, сквозь прорези видно, совпала ли примета
Scenes.yara = (g, W, H, t, S) => {
  const s = Math.min(11, W * .56 / 48, (H - 130) / 24), w = 48 * s, h = 24 * s, x = W / 2 - w / 2, y = H / 2 + 30 - h / 2, T = 2.2, n = Math.floor(t / T), p = (t % T) / T;
  sheet(g, S, x, y, s, () => ({a: S.k ? 1 : .5, col: S.k ? S.c : "ice"}));
  const pw = 13, ph = 9;
  const plate = (id, X, Y, a, scan) => {
    if (a < .03) return;
    g.save(); g.translate(X, Y);
    g.fillStyle = rgba("18,30,68", a * .93); g.strokeStyle = rgba("steel", a * .9); g.lineWidth = 1.2;
    g.beginPath(); g.roundRect(0, 0, pw * s, ph * s, 6); g.fill(); g.stroke();
    for (let k = 0; k < 11; k++) {                         // прорези: у каждой приметы свой рисунок
      const q = 1 + Math.floor(rnd(id * 17 + k) * (pw - 3)), r = 1 + Math.floor(rnd(id * 29 + k * 3) * (ph - 2)), l = 1 + Math.floor(rnd(id + k * 11) * 2);
      const col = Math.round((X - x) / s) + q, ro = Math.round((Y - y) / s) + r;
      for (let j = 0; j < l; j++) {
        g.fillStyle = "#070C1B"; g.fillRect((q + j) * s, r * s, s, s);
        const c = S.P[clamp01(ro / 23) * 23 * PCOLS | 0 ? Math.max(0, Math.min(23, ro)) * PCOLS + Math.max(0, Math.min(63, Math.floor((col + j) * 64 / 48))) : 0];
        if (scan) cell(g, c, (q + j) * s, r * s, s, 1.9 * a); else { g.strokeStyle = rgba("steel", a * .5); g.strokeRect((q + j) * s + .5, r * s + .5, s - 1, s - 1) }
      }
    }
    g.restore();
  };
  const spot = id => [x + Math.floor(rnd(id * 3.3) * (48 - pw)) * s, y + Math.floor(rnd(id * 5.7) * (24 - ph)) * s];
  for (let k = 3; k >= 1; k--) plate(n + k, W * .015 - k * 16 + 20, H * .60 - k * 12, (.5 - k * .1) * (1 - S.k), false);
  for (let k = 0; k < 3; k++) plate(n - 1 - k, W * .985 - pw * s + k * 16 - 20, H * .42 + k * 12, (.32 - k * .08) * (1 - S.k), false);
  if (!S.k && S.l.stage === "look") {
    const a = [W * .015 + 20, H * .60], b = spot(n), c = [W * .985 - pw * s - 20, H * .42], q = p < .3 ? smooth(p / .3) : p < .72 ? 1 : 1 + smooth((p - .72) / .28);
    const X = q <= 1 ? lerp(a[0], b[0], q) : lerp(b[0], c[0], q - 1), Y = q <= 1 ? lerp(a[1], b[1], q) : lerp(b[1], c[1], q - 1);
    plate(n, X, Y, q > 1 ? 2 - q * .85 : .45 + q * .5, q === 1);
    if (q === 1) { const m = (p - .3) / .42; g.fillStyle = rgba("ice", .5); g.fillRect(X, Y + ph * s + 5, pw * s * m, 2) }
  }
};

// ---------- Atomdrift: признаки файла собираются в молекулу, ядро наклоняется к «чисто» или «вирус»
Scenes.atomscan = (g, W, H, t, S) => {
  const s = Math.min(7, W * .27 / 40), px = W * .045, py = H / 2 + 26 - 12 * s, X = [W * .40, W * .56, W * .70], N = [12, 8, 5], cy = H / 2 + 26, rot = t * .25;
  const Y = (l, i) => cy + (i - (N[l] - 1) / 2) * (H - 150) / N[0] * [1, 1.35, 1.7][l] + Math.sin(t * .8 + i * 1.9 + l) * 4 * (1 - S.k);
  const feat = i => { let d = 0; for (let q = 0; q < 64; q += 2) d += S.P[i * 2 * PCOLS + q].d; return d / 288 };      // настоящая плотность строк файла
  const row = Math.floor(t * 3) % 12;
  sheet(g, S, px, py, s, (i, c, q, r) => ({a: S.k ? 1 : (r >> 1) === row ? 1.9 : .7, col: S.k ? S.c : "ice"}), 40, 24);
  for (let l = 0; l < 2; l++) for (let i = 0; i < N[l]; i++) for (let j = 0; j < N[l + 1]; j++) {
    const w = rnd(i * 13 + j * 7 + l * 101); if (w < .45) continue;
    const a = [X[l], Y(l, i)], b = [X[l + 1], Y(l + 1, j)], f = feat(i % 12);
    line(g, [a, b], S.k ? S.c : "steel", .08 + f * w * .28);
    const p = (t * (.35 + w * .4) + w * 9) % 1; if (!S.k && w > .62) { g.fillStyle = rgba("ice", .75 * Math.sin(p * Math.PI)); g.fillRect(lerp(a[0], b[0], p) - 1.3, lerp(a[1], b[1], p) - 1.3, 2.6, 2.6) }
  }
  for (let i = 0; i < 12; i++) line(g, [[px + 40 * s + 8, py + (i * 2 + 1) * s], [X[0] - 9, Y(0, i)]], "steel", i === row && !S.k ? .8 : .16);
  for (let l = 0; l < 3; l++) for (let i = 0; i < N[l]; i++) { const f = feat((i + l * 3) % 12); g.beginPath(); g.arc(X[l], Y(l, i), 3.5 + f * 5.5, 0, 7); g.fillStyle = rgba(S.k ? S.c : l || i !== row ? "steel" : "ice", .35 + f * .6); g.fill() }
  const ax = W * .86, R = Math.min(62, W * .07); glow(g, ax, cy, R * 2, S.c, .16 + S.k * .2);
  for (let j = 0; j < 5; j++) line(g, [[X[2] + 9, Y(2, j)], [ax - R * .5, cy]], S.k ? S.c : "steel", .22);
  for (let k = 0; k < 3; k++) {
    g.save(); g.translate(ax, cy); g.rotate(k * Math.PI / 3 + rot * .4 * (1 - S.k)); g.beginPath(); g.ellipse(0, 0, R, R * .36, 0, 0, 7); g.strokeStyle = rgba(S.k ? S.c : "ice", .45); g.lineWidth = 1.2; g.stroke();
    const a = t * (1.1 + k * .3) * (1 - S.k * .85) + k * 2; g.beginPath(); g.arc(Math.cos(a) * R, Math.sin(a) * R * .36, 3.6, 0, 7); g.fillStyle = rgba("ice", .95); g.fill(); g.restore();
  }
  g.beginPath(); g.arc(ax, cy, 12 + (1 - S.k) * Math.sin(t * 2) * 1.5, 0, 7); g.fillStyle = rgba(S.k ? S.c : "ice", .9); g.fill();
};

// ---------- Подпись: гильош, как на банкнотах и паспортах. Линии сплетаются, пока подпись проверяется; без подписи узор остаётся пунктиром
Scenes.signature = (g, W, H, t, S) => {
  const cx = W / 2, cy = H / 2 + 34, R = Math.min(H * .345, 170), d = (S.j.details || [])[0], good = d?.status === "Valid", none = S.k && !good, c = S.k ? (good ? "ok" : S.c) : "ice";
  const go = S.k ? 1 : (t * .16) % 1.15, a = none ? 1.5 : 1;
  glow(g, cx, cy, R * 1.8, S.c, .10 + S.k * .08);
  if (none) g.setLineDash([2, 6]);
  const band = (n, r0, amp, lines, turn, al) => {         // семейство одинаковых волн со сдвигом: вместе они дают сетку, которую трудно подделать
    for (let l = 0; l < lines; l++) {
      const on = clamp01(go * lines * 1.1 - l); if (on <= 0) continue;
      g.strokeStyle = rgba(c, al * a); g.lineWidth = .9; g.beginPath();
      for (let i = 0; i <= 200 * on; i++) { const q = i / 200 * Math.PI * 2, r = R * (r0 + amp * Math.sin(n * q + l / lines * Math.PI * 2) * Math.cos(2 * q + turn)); g.lineTo(cx + Math.cos(q + turn) * r, cy + Math.sin(q + turn) * r) }
      g.stroke();
    }
  };
  const tw = t * .05 * (1 - S.k); band(12, .80, .17, 12, tw, .42); band(8, .50, .14, 10, -tw, .48); band(6, .24, .10, 8, tw * 1.5, .55);
  g.setLineDash([]);
  for (let i = 0; i < 128; i++) {                          // по кругу — сам файл: 128 клеток портрета
    const u = i / 128 * Math.PI * 2 - Math.PI / 2, k = S.P[Math.floor(i * 1536 / 128)], on = S.k || i / 128 < go, l = 5 + k.d * 1.8, r = R * 1.08;
    line(g, [[cx + Math.cos(u) * r, cy + Math.sin(u) * r], [cx + Math.cos(u) * (r + l), cy + Math.sin(u) * (r + l)]], on ? c : "steel", on ? .8 : .28, 2);
  }
  if (!S.k && go < 1) { const u = go * Math.PI * 2 - Math.PI / 2; glow(g, cx + Math.cos(u) * R * 1.13, cy + Math.sin(u) * R * 1.13, 22, "ice", .7) }
};

// отпечаток файла штрихкодом: ширина и яркость полосок — настоящие знаки SHA-256
function barcode(g, sha, x, y, w, h, a, col, upto = 1){
  const n = 64, s = w / n; for (let i = 0; i < n * upto; i++) { const v = parseInt(sha?.[i] ?? "0", 16) / 15; g.fillStyle = rgba(col, a * (.3 + v * .7)); g.fillRect(x + i * s, y, Math.max(1, s * (.25 + v * .6)), h) }
}
// ---------- CIRCL: библиотека известных файлов. Каждый корешок — отпечаток, ищем такой же
Scenes.circl = (g, W, H, t, S) => {
  const known = (S.j.details || []).some(d => d.known), sha = S.l.sha, mv = (1 - S.k), find = S.k, cx = W / 2;
  for (let r = 0; r < 3; r++) {
    const y = 104 + r * (H - 150) / 3, h = (H - 150) / 3 - 14, v = [22, -34, 27][r], bw = 15, off = S.sum("sh" + r, v * mv);
    for (let i = -1; i < W / bw + 1; i++) {
      const id = i - Math.floor(off / bw), x = i * bw + ((off % bw) + bw) % bw, hh = h * (.72 + rnd(id * 3 + r * 77) * .28), mid = r === 1 && Math.abs(x + bw / 2 - cx) < bw / 2 + .5;
      if (mid && find) { g.strokeStyle = rgba(known ? "ok" : "mute", .9); g.setLineDash(known ? [] : [3, 4]); g.strokeRect(cx - 9, y - (known ? 16 * S.k : 0), 18, h); g.setLineDash([]); if (known) { g.fillStyle = rgba("ok", .35); g.fillRect(cx - 9, y - 16 * S.k, 18, h) } continue }
      const near = r === 1 ? Math.max(0, 1 - Math.abs(x - cx) / 90) : 0;
      g.fillStyle = rgba("steel", .10 + rnd(id * 7 + r) * .16 + near * .25); g.fillRect(x + 1, y + h - hh, bw - 2, hh);
      for (let k = 0; k < 7; k++) if (rnd(id * 11 + k + r * 5) > .4) { g.fillStyle = rgba("ice", .10 + near * .5); g.fillRect(x + 3.5, y + h - hh + 6 + k * 5, bw - 7, 1 + rnd(id + k) * 2) }
    }
    line(g, [[0, y + h + 1.5], [W, y + h + 1.5]], "steel", .4, 1.5);
  }
  const y1 = 104 + (H - 150) / 3; glow(g, cx, y1 + (H - 150) / 6, 130, S.k ? (known ? "ok" : "mute") : "ice", .16);
  g.fillStyle = rgba("10,17,36", .86); g.fillRect(cx - 170, H - 44, 340, 30); barcode(g, sha, cx - 160, H - 39, 320, 20, .95, S.k && known ? "ok" : "ice", S.l.stage === "hash" ? S.l.pct || .05 : 1);
};

// ---------- Detect It Easy: файл расходится на слои, у каждого после проверки своя подпись. Слои — настоящие куски файла
Scenes.die = (g, W, H, t, S) => {
  const d = (S.j.details || [])[0], tag = d ? [...(d.hide || []).map(x => [x, "warn"]), ...(d.box || []).map(x => [x, "ice"]), ...(d.made || []).map(x => [x, "steel"])].slice(0, 5) : [];
  const n = 5, s = Math.min(8.5, W * .5 / 48), w = 40 * s, h = 8 * s, cx = S.k && tag.length ? lerp(W / 2, W * .36, smooth(S.k)) : W / 2, open = S.k ? 1 : .55 + Math.sin(t * .9) * .25, gap = Math.min(62, (H - 210) / 5) * open, top = H / 2 + 36 - gap * 2;
  const scan = (t * .8) % n;
  for (let i = n - 1; i >= 0; i--) {                       // снизу вверх: верхний слой закрывает нижние
    const y = top + i * gap, hot = S.k ? 0 : Math.max(0, 1 - Math.abs(scan - i) * 1.6), own = tag[i], c = S.k ? (own ? own[1] : "steel") : "ice";
    g.save(); g.transform(1, 0, -.72, .5, cx - w / 2 + h * .36, y - h * .25);
    g.fillStyle = rgba("12,21,50", .94); g.strokeStyle = rgba(c, .35 + hot * .6 + (S.k && own ? .3 : 0)); g.lineWidth = 1.2; g.beginPath(); g.roundRect(-6, -6, w + 12, h + 12, 7); g.fill(); g.stroke();
    sheet(g, {P: S.P.slice(i * 4 * PCOLS)}, 0, 0, s, () => ({a: .75 + hot * 1.3 + (S.k && own ? .5 : 0), col: c === "steel" ? "ice" : c}), 40, 8);
    g.restore();
    if (S.k && own) {
      const a = clamp01(S.k * 2 - i * .2), x = cx + w / 2 + 4, tx = Math.max(x + 34, W * .66);
      line(g, [[x, y], [lerp(x, tx - 10, a), y]], own[1], .7 * a, 1.2);
      text(g, own[0].name.slice(0, 34), tx, y - (own[0].version ? 7 : 0), a, 14, "ice", "left", 600);
      if (own[0].version) text(g, own[0].version.slice(0, 34), tx, y + 10, a * .7, 12.5);
    }
  }
};

// ---------- MalwareBazaar: стена картотеки вирусов. Луч сверяет отпечаток файла с карточками; совпавшая загорается
Scenes.bazaar = (g, W, H, t, S) => {
  const hit = (S.j.details || []).find(d => d.verdict === "threat"), sha = S.l.sha || (S.j.details || [])[0]?.sha, cw = 92, ch = 54, cols = Math.ceil(W / cw) + 1, rows = Math.max(3, Math.floor((H - 176) / ch)), off = S.sum("wall", 16 * (1 - S.k)), y0 = 92;
  const beam = (t * .32) % 1 * W, mid = [W / 2, y0 + rows * ch / 2];
  for (let r = 0; r < rows; r++) for (let q = -1; q < cols; q++) {
    const dir = r % 2 ? -1 : 1, o = ((off * dir) % cw + cw) % cw, id = q - Math.floor(off * dir / cw) + r * 131, x = q * cw + o, y = y0 + r * ch, near = S.k ? 0 : Math.max(0, 1 - Math.abs(x + cw / 2 - beam) / 80), dim = 1 - S.k * (hit ? .72 : .5);
    g.fillStyle = rgba("16,27,62", .9 * dim); g.strokeStyle = rgba(near > .3 ? "ice" : "steel", (.16 + near * .6) * dim); g.lineWidth = 1; g.beginPath(); g.roundRect(x + 4, y + 4, cw - 8, ch - 8, 5); g.fill(); g.stroke();
    for (let k = 0; k < 24; k++) { const v = rnd(id * 31 + k); g.fillStyle = rgba("ice", (.12 + v * .22 + near * .5) * dim); g.fillRect(x + 12 + k * (cw - 24) / 24, y + 14, 1 + v * 1.6, ch - 28) }
  }
  if (!S.k && S.l.stage !== "hash") { const l = g.createLinearGradient(beam - 70, 0, beam + 6, 0); l.addColorStop(0, rgba("ice", 0)); l.addColorStop(1, rgba("ice", .16)); g.fillStyle = l; g.fillRect(beam - 70, y0, 76, rows * ch) }
  const c = hit ? "bad" : S.k ? "steel" : "ice", w = hit ? lerp(250, 320, S.k) : 250, h = hit ? lerp(66, 108, S.k) : 66;      // карточка нашего файла
  glow(g, mid[0], mid[1], 190, c, .2); g.fillStyle = rgba("9,15,36", .97); g.strokeStyle = rgba(c, .95); g.lineWidth = 1.6; g.beginPath(); g.roundRect(mid[0] - w / 2, mid[1] - h / 2, w, h, 8); g.fill(); g.stroke();
  barcode(g, sha, mid[0] - w / 2 + 16, mid[1] - h / 2 + 14, w - 32, 38, 1, c, S.l.stage === "hash" ? S.l.pct || .05 : 1);
  if (hit && S.k > .4) text(g, (hit.family || tr("Есть в базе вирусов")).slice(0, 36), mid[0], mid[1] + h / 2 - 24, (S.k - .4) / .6, 17, "ice", "center", 600);
};

// ---------- Hybrid Analysis: кольцо капсул-песочниц, луч проверяет, был ли этот файл в одной из них
Scenes.hybrid = (g, W, H, t, S) => {
  const cx = W / 2, cy = H / 2 + 34, RX = Math.min(W * .36, 380), RY = 82, n = 14, found = (S.j.details || []).some(d => !d.missing), step = Math.PI * 2 / 14, list = [];
  let a0 = S.sum("rot", .32 * (1 - S.k)); if (S.k) { const at = Math.PI / 2 - Math.round((Math.PI / 2 - a0) / step) * step; a0 = S.m.rot = lerp(a0, at, Math.min(1, S.dt * 5 + (calm() ? 1 : 0))) }      // найденная (или пустая) капсула встаёт ровно под луч
  for (let i = 0; i < n; i++) { const a = a0 + i / n * Math.PI * 2; list.push([Math.sin(a), a, i]) }
  list.sort((p, q) => p[0] - q[0]);
  g.beginPath(); g.ellipse(cx, cy + 46, RX, RY, 0, 0, 7); g.strokeStyle = rgba("steel", .35); g.lineWidth = 1; g.stroke();
  g.beginPath(); g.ellipse(cx, cy + 46, RX * .8, RY * .8, 0, 0, 7); g.strokeStyle = rgba("steel", .16); g.stroke();
  list.forEach(([z, a, i], o) => {
    const x = cx + Math.cos(a) * RX, y = cy + z * RY, k = .62 + (z + 1) * .28, w = 34 * k, h = 96 * k, front = o === n - 1, al = .25 + (z + 1) * .32, c = front && S.k ? (found ? S.c : "mute") : "ice";
    if (front) { g.fillStyle = rgba(c, .10); g.beginPath(); g.moveTo(cx - 7, 92); g.lineTo(cx + 7, 92); g.lineTo(x + w * .7, y + h / 2); g.lineTo(x - w * .7, y + h / 2); g.fill() }
    g.beginPath(); g.roundRect(x - w / 2, y - h / 2, w, h, w / 2); g.fillStyle = rgba("16,27,62", .92); g.fill(); g.strokeStyle = rgba(c, al); g.lineWidth = front ? 2 : 1; if (front && S.k && !found) g.setLineDash([4, 5]); g.stroke(); g.setLineDash([]);
    if (front && S.k && !found) return;
    for (let q = 0; q < 4; q++) for (let r = 0; r < 11; r++) cell(g, S.P[(i * 97 + q * 13 + r * 41) % 1536], x - w * .32 + q * w * .16, y - h * .34 + r * h * .062, w * .16, al * (front ? 1.7 : .8), c);
  });
  barcode(g, S.l.sha, cx - 60, 74, 120, 14, .9, "ice", S.l.stage === "hash" ? S.l.pct || .05 : 1);
};

// общая для облачных сцен часть: файл слева отдаёт клетки по настоящей доле отправленного
function cloudState(S){
  const L = S.l, been = L.been || [], sent = L.stage === "send" ? S.ease("pct", L.pct || 0, 2.5) : been.includes("send") && been.includes("wait") ? 1 : 0;
  const D = (S.j.details || []).filter(d => d.engines?.length)[0], E = D ? D.engines.map(e => [e.e, e.c, e.r]) : L.answers || [];
  return {sent, E, sending: L.stage === "send" && !S.k, asking: ["hash", "ask", "start", "pack", "turn"].includes(L.stage) && !S.k, D};
}
const ENG = {malicious: "bad", suspicious: "warn", undetected: "ice", harmless: "ice"};
// ---------- VirusTotal: амфитеатр. Каждое место — антивирус; файл прилетает на сцену кусками, места загораются, когда антивирус ответил
// Кто это за антивирус: страна и компания. Кого здесь нет, того подписываем только именем
const AV_FROM = {AhnLab: "Антивирус из Южной Кореи", ALYac: "Антивирус из Южной Кореи", TACHYON: "Антивирус из Южной Кореи", ViRobot: "Антивирус из Южной Кореи", Avira: "Антивирус из Германии", GData: "Антивирус из Германии",
  Bitdefender: "Антивирус из Румынии", ESET: "Антивирус из Словакии", Sophos: "Антивирус из Великобритании", IKARUS: "Антивирус из Австрии", K7: "Антивирус из Индии", QuickHeal: "Антивирус из Индии",
  Bkav: "Антивирус из Вьетнама", CMC: "Антивирус из Вьетнама", Lionic: "Антивирус с Тайваня", TrendMicro: "Антивирус из Японии", Varist: "Антивирус из Исландии", Arcabit: "Антивирус из Польши", Panda: "Антивирус из Испании",
  Avast: "Антивирус из Чехии", AVG: "Антивирус из Чехии, один движок с Avast", WithSecure: "Антивирус из Финляндии", FSecure: "Антивирус из Финляндии", Emsisoft: "Антивирус из Новой Зеландии", Acronis: "Защита от компании Acronis, Швейцария",
  Kaspersky: "Антивирус из России", DrWeb: "Антивирус из России", VBA32: "Антивирус из Беларуси", Zillya: "Антивирус из Украины", Rising: "Антивирус из Китая", Tencent: "Антивирус из Китая", Huorong: "Антивирус из Китая", Jiangmin: "Антивирус из Китая", Kingsoft: "Антивирус из Китая",
  ClamAV: "Бесплатный антивирус с открытым кодом, Cisco", Microsoft: "Тот же движок, что в Защитнике Windows", Malwarebytes: "Антивирус из США", Webroot: "Антивирус из США", SentinelOne: "Защита для компаний, США", CrowdStrike: "Защита для компаний, США",
  Trellix: "Защита для компаний, бывший McAfee Enterprise", McAfee: "Антивирус из США", Symantec: "Защита для компаний, США", Fortinet: "Защита для компаний, США", Xcitium: "Антивирус из США, бывший Comodo",
  OPSWAT: "ИИ самого MetaDefender: судит по виду файла"};
const avFrom = n => { const s = String(n).replace(/[^a-z0-9]/gi, "").toLowerCase(), k = Object.keys(AV_FROM).find(x => s.startsWith(x.toLowerCase())); return k ? AV_FROM[k] : "" };
const avSaid = e => e[1] === "malicious" ? "Считает файл опасным" : e[1] === "suspicious" ? "Файл кажется ему подозрительным" : ["undetected", "harmless"].includes(e[1]) ? "Ничего не нашёл" : "Этот файл не проверял";
const avHit = e => ({t: e[0], from: avFrom(e[0]), said: avSaid(e), name: ["malicious", "suspicious"].includes(e[1]) ? e[2] || "" : "", c: ENG[e[1]] || "mute"});
Scenes.virustotal = (g, W, H, t, S) => {
  const {sent, E, sending, asking} = cloudState(S), s = Math.min(6.4, W * .27 / 40), px = W * .05, py = H / 2 + 30 - 12 * s, cx = W * .67, cy = H - 56, total = 40 * 24;
  let n = 0; S.hits = [];
  glow(g, cx, cy, 210, S.k ? S.c : "steel", .20);
  for (let r = 0; r < 4; r++) {                             // места
    const cnt = [13, 16, 20, 23][r], R = 118 + r * Math.min(42, (H - 230) / 4.2);
    for (let i = 0; i < cnt; i++, n++) {
      const a = Math.PI + (i + .5) / cnt * Math.PI, x = cx + Math.cos(a) * R * 1.32, y = cy + Math.sin(a) * R, e = E[Math.floor(n * 72 / 72)], k = S.pop("e" + n, e ? 1 : 0), c = e ? ENG[e[1]] || "mute" : "steel";
      const flag = e && (e[1] === "malicious" || e[1] === "suspicious"), wave = !e && !S.k && (S.l.stage === "wait" || asking) ? .3 * Math.max(0, 1 - Math.abs(((t * (asking ? 70 : 150)) % 420) - (R - 60)) / 34) : 0;
      g.save(); g.translate(x, y - k * (flag ? 9 : 2)); g.rotate(a + Math.PI / 2);
      g.beginPath(); g.roundRect(-7, -5 - (flag ? 3 * k : 0), 14, 10 + (flag ? 6 * k : 0), 3); g.fillStyle = rgba(c, e ? (c === "mute" ? .3 : .30 + .62 * k) : .10 + wave); g.fill(); g.strokeStyle = rgba(c, .35 + wave); g.lineWidth = 1; g.stroke(); g.restore();
      if (flag) glow(g, x, y - 9, 26, c, .45 * k);
      if (e) { S.hits.push({x, y: y - 12, ...avHit(e), far: (a, b) => Math.hypot(x - a, y - b)}); if (S.hot === e[0]) { g.beginPath(); g.arc(x, y - 2, 13, 0, 7); g.strokeStyle = rgba("ice", .95); g.lineWidth = 1.6; g.stroke() } }
    }
  }
  const mx = q => cx - 20 * s * .72 + q * s * .72, my = r => cy - 24 * s * .72 + r * s * .72 + 24;
  sheet(g, S, px, py, s, (i, c, q, r) => { const at = rnd(i) * .35 + (r * 40 + q) / total * .65; return at < sent ? {a: .22} : {a: 1} }, 40, 24);
  if (sent > 0) sheet({...{}, set fillStyle(v){ g.fillStyle = v }, fillRect: (...a) => g.fillRect(...a)}, S, mx(0), my(0), s * .72, (i, c, q, r) => { const at = rnd(i) * .35 + (r * 40 + q) / total * .65; return at < sent - .015 ? {a: 1.2, col: S.k ? S.c : "ice"} : 0 }, 40, 24);
  if (sending) for (let k = 0; k < 26; k++) {               // куски в пути; чем быстрее интернет, тем их больше и тем они быстрее
    const p = (t * (.22 + Math.min(.5, (S.l.bps || 3e4) / 4e6)) + k / 26) % 1, i = Math.floor(clamp01(sent + rnd(k + Math.floor(t * .22 + k / 26)) * .06) * (total - 1)), A = [px + (i % 40) * s, py + Math.floor(i / 40) * s], C = [mx(i % 40), my(Math.floor(i / 40))], b = bez(A, [lerp(A[0], C[0], .5), Math.min(A[1], C[1]) - 90 - rnd(k) * 50], C, smooth(p));
    cell(g, {k: 3, d: 9}, b[0], b[1], s * lerp(1, .72, p), 1.3);
  }
  if (asking) { const p = (t * .45) % 1, b = bez([px + 20 * s, py - 10], [W * .42, 70], [cx, cy - 20], smooth(p)); barcode(g, S.l.sha, b[0] - 34, b[1] - 5, 68, 10, Math.sin(p * Math.PI) * .95, "ice") }
};

// ---------- MetaDefender: тоннель. Файл пролетает сквозь кольца, каждое кольцо — отдельный антивирус
Scenes.metadefender = (g, W, H, t, S) => {
  const {sent, E, sending, asking} = cloudState(S), n = S.k && E.length ? Math.max(2, Math.min(30, E.length)) : Math.max(21, Math.min(30, E.length)), cx0 = W * .30, cx1 = W * .92, cy = H / 2 + 28, s = 5.4, px = W * .045; S.hits = [];
  const fly = S.k ? 1 : S.l.stage === "wait" ? (t * .22) % 1 : -1;
  sheet(g, S, px, cy - 12 * s, s, (i, c, q, r) => ({a: (q / 34 * .7 + rnd(i) * .3) > 1 - sent ? .18 : 1}), 34, 24);
  for (let i = 0; i < n; i++) {
    const p = i / (n - 1), x = lerp(cx0, cx1, Math.pow(p, .82)), R = lerp(H * .30, H * .11, p), e = E[i], k = S.pop("m" + i, e ? 1 : 0), c = e ? ENG[e[1]] || "mute" : "steel", hot = e && S.hot === e[0], hit = fly >= 0 && !S.k ? Math.max(0, 1 - Math.abs(fly - p) * 9) : 0;
    const wave = asking ? .35 * Math.max(0, 1 - Math.abs(((t * .4) % 1.3) - p) * 7) : 0;
    g.beginPath(); g.ellipse(x, cy, R * .30, R, 0, 0, 7); g.strokeStyle = rgba(c, hot ? 1 : (.22 + k * .55 + hit * .5 + wave) * (S.hot ? .45 : 1)); g.lineWidth = 1.4 + k * 1.2 + hit * 2 + (hot ? 1.8 : 0); g.stroke();
    if (e && (e[1] === "malicious" || e[1] === "suspicious")) glow(g, x, cy - R, 26, c, .6);
    if (e) S.hits.push({x, y: cy - R, ...avHit(e), far: (mx, my) => {        // расстояние от мыши до линии кольца
      const A = R * .30, dx = mx - x, dy = my - cy, f = dx * dx / A / A + dy * dy / R / R;
      return Math.abs(f - 1) / Math.max(.02, 2 * Math.hypot(dx / A / A, dy / R / R));
    }});
  }
  const at = p => [lerp(cx0, cx1, Math.pow(p, .82)), cy];
  if (sending) for (let k = 0; k < 30; k++) { const p = (t * .35 + k / 30) % 1, y = (rnd(k) - .5) * 24 * s; cell(g, {k: 3, d: 8}, lerp(px + 34 * s, cx0 + 6, smooth(p)), cy + y * (1 - p * .7), 5, Math.sin(p * Math.PI) * 1.3) }
  if (fly >= 0) { const [x] = at(S.k ? 1 : fly), z = lerp(4, 1.7, S.k ? 1 : fly); sheet(g, S, x - 8 * z + (S.k ? 32 : 0), cy - 12 * z, z, () => ({a: 1.5, col: S.k ? S.c : "ice"}), 16, 24) }
};

// ---------- Filescan: рентген. Файл разложен на слои, плоскость света проходит их сверху вниз
Scenes.filescan = (g, W, H, t, S) => {
  const {sent, sending, asking} = cloudState(S), n = 6, cx = W * .55, top = 122, gap = (H - 215) / (n - 1), s = Math.min(9.5, W / 100), wait = S.l.stage === "wait" || S.k, ready = S.k ? 1 : sending ? sent : wait ? 1 : 0;
  const scan = S.k ? 2 : wait || asking ? (t * .3) % 1.15 : -1;
  for (let l = n - 1; l >= 0; l--) {
    const y = top + l * gap, have = clamp01(ready * n - (n - 1 - l)), lit = scan >= 0 && scan < 2 ? Math.max(0, 1 - Math.abs(scan - l / (n - 1)) * 6) : 0, c = S.k ? S.c : "ice", w = 32, h = 4;
    const iso = (q, r) => [cx + (q - w / 2) * s * .92 - (r - h) * s * 1.7 + 12, y + (q - w / 2) * s * .14 + r * s * .9];
    const P = [iso(-.6, -.4), iso(w + .6, -.4), iso(w + .6, 8.4), iso(-.6, 8.4)];
    g.beginPath(); P.forEach(p => g.lineTo(...p)); g.closePath(); g.fillStyle = rgba("16,28,64", .72); g.fill(); g.strokeStyle = rgba(c, .16 + have * .22 + lit * .6); g.lineWidth = 1 + lit; g.stroke();
    if (have > 0 || lit || !sending) for (let r = 0; r < 8; r++) for (let q = 0; q < w; q++) {
      const k = S.P[(l * 4 + (r >> 1)) * PCOLS + q * 2 + (r & 1)]; if (sending && (q + r * w) / (w * 8) > have) continue;
      const [x, yy] = iso(q, r); g.fillStyle = rgba(c, cellA(k) * (.32 + have * .7 + lit * 1.2)); g.fillRect(x, yy, s * .72, s * (k.k === 1 ? .28 : .58));
    }
  }
  if (sending) for (let k = 0; k < 18; k++) { const p = (t * .4 + k / 18) % 1, l = clamp01(1 - sent); cell(g, {k: 3, d: 8}, lerp(W * .04, cx - 130, smooth(p)), lerp(H * .5 + (rnd(k) - .5) * 120, top + l * (n - 1) * gap + 14, smooth(p)), 7, Math.sin(p * Math.PI) * 1.4) }
};

// ---------- Полигон: плата поддельного компьютера под стеклом. Программа в центре; к чему она прикасается, то и загорается
const ZONE = {files: [-3.1, -1.7, "файлы"], docs: [-3.1, 1.5, "документы"], secrets: [-.9, 3.2, "пароли"], registry: [-.9, -3.2, "реестр"],
  net: [3.3, -1.6, "сеть"], apps: [1.5, -3.2, "программы"], desk: [1.5, 3.2, "экран и клавиши"], clock: [3.3, 1.5, "часы"]};
const RISK = {docs: 1, secrets: 1};
Scenes.polygon = (g, W, H, t, S) => {
  const L = S.l, u = Math.min(W / 13.2, (H - 100) / 7.9), cx = W / 2, cy = H / 2 + 36, live = L.stage === "run" && !S.k, on = S.ease("on", live || S.k || (L.been || []).includes("run") ? 1 : 0, 2);
  const iso = (x, y, z = 0) => [cx + (x - y) * u * .86, cy + (x + y) * u * .43 - z * u];
  const box = (x, y, w, d, z0, h, c, a, fill = 1) => {      // брусок: крышка светлее, бока темнее
    const A = iso(x - w, y - d, z0 + h), B = iso(x + w, y - d, z0 + h), C = iso(x + w, y + d, z0 + h), D = iso(x - w, y + d, z0 + h), C0 = iso(x + w, y + d, z0), D0 = iso(x - w, y + d, z0), B0 = iso(x + w, y - d, z0);
    const poly = (P, k) => { g.beginPath(); P.forEach(p => g.lineTo(...p)); g.closePath(); g.fillStyle = "#0B1430"; g.fill(); g.fillStyle = rgba(c, a * k * fill); g.fill(); g.strokeStyle = rgba(c, Math.min(.9, a * 1.3)); g.lineWidth = 1; g.stroke() };
    poly([D, C, C0, D0], .35); poly([B, C, C0, B0], .55); poly([A, B, C, D], 1);
  };
  // новые поступки встают в очередь и по одному уходят импульсами к своим местам
  S.q ||= []; S.z ||= {}; S.pulse ||= []; S.seen ??= -1;
  if (S.run !== L.run) { S.run = L.run; S.seen = -1 }
  for (const a of L.acts || []) if (a[0] > S.seen) { S.seen = a[0]; if (S.q.length < 16) S.q.push(a) }
  if (S.q.length && t - (S.last || 0) > .11) { const a = S.q.shift(); S.last = t; S.pulse.push({z: a[1], a, t0: t}) }
  S.pulse = S.pulse.filter(p => { if (t - p.t0 < .55) return true; S.z[p.z] = 1; if (!S.say || t - S.say.t0 > .7) S.say = {...p, t0: t}; return false });
  for (const k in S.z) S.z[k] = Math.max(0, S.z[k] - S.dt * .8);
  // плата
  const e = 4.55, P = [iso(-e, -e), iso(e, -e), iso(e, e), iso(-e, e)];
  glow(g, cx, cy, W * .36, S.k ? S.c : "steel", .13);
  g.beginPath(); P.forEach(p => g.lineTo(...p)); g.closePath(); g.fillStyle = rgba("13,22,52", .9); g.fill(); g.strokeStyle = rgba("steel", .5); g.lineWidth = 1.2; g.stroke();
  for (let k = -4; k <= 4; k++) { line(g, [iso(k, -e), iso(k, e)], "steel", .07); line(g, [iso(-e, k), iso(e, k)], "steel", .07) }
  const cnt = L.zones || {};
  for (const [k, [x, y]] of Object.entries(ZONE)) {          // дорожки
    const z = S.z[k] || 0, was = cnt[k] ? 1 : 0; line(g, [iso(0, 0), iso(x, 0), iso(x, y)], RISK[k] && z ? "warn" : "ice", .07 + on * .08 + was * .12 + z * .5, 1.4 + z);
  }
  for (const p of S.pulse) { const [x, y] = ZONE[p.z] || [0, 0], f = smooth((t - p.t0) / .55), l1 = Math.abs(x), l2 = Math.abs(y), d = f * (l1 + l2), q = d < l1 ? iso(Math.sign(x) * d, 0) : iso(x, Math.sign(y) * (d - l1)); glow(g, q[0], q[1], 15, "ice", .9); g.fillStyle = rgba("ice", 1); g.fillRect(q[0] - 2.5, q[1] - 2.5, 5, 5) }
  const draw = {
    files: (x, y, c, a, z) => { for (let i = 0; i < 3; i++) box(x, y, .62, .46, i * .24 + z * i * .10, .13, c, a) },
    docs: (x, y, c, a, z) => { for (let i = 0; i < 4; i++) box(x - .42 + i * .28, y, .05, .5, 0, .62 + (i === 1 ? z * .3 : 0), c, a) },
    secrets: (x, y, c, a, z) => { box(x, y, .5, .5, 0, .82, c, a); const q = iso(x + .5, y, .42); g.beginPath(); g.ellipse(q[0], q[1], u * .16, u * .2, -.4, 0, 7); g.strokeStyle = rgba(c, .9); g.lineWidth = 1.6; g.stroke(); const w = t * z * 6; line(g, [q, [q[0] + Math.cos(w) * u * .14, q[1] + Math.sin(w) * u * .17]], c, .9, 1.6) },
    registry: (x, y, c, a, z) => { for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) box(x - .44 + i * .44, y - .44 + j * .44, .16, .16, 0, .16 + rnd(i * 3 + j) * .3 + z * rnd(i + j * 5 + Math.floor(t * 6)) * .5, c, a) },
    net: (x, y, c, a, z) => { box(x, y, .34, .34, 0, .14, c, a); line(g, [iso(x, y, .14), iso(x, y, 1.15)], c, .8, 2); const q = iso(x, y, 1.15); for (let i = 1; i < 4; i++) { const p = z ? (t * 1.4 + i / 3) % 1 : i / 4; g.beginPath(); g.ellipse(q[0], q[1], u * p * .62, u * p * .31, 0, 0, 7); g.strokeStyle = rgba(c, z ? (1 - p) * .9 : a * .5); g.lineWidth = 1.3; g.stroke() } },
    apps: (x, y, c, a, z) => { for (let i = 0; i < 3; i++) box(x - .4 + i * .4, y - .2 + i * .18, .15, .34, 0, .42 + i * .16 + (i === Math.floor(t * 3) % 3 ? z * .3 : 0), c, a) },
    desk: (x, y, c, a, z) => { box(x, y, .72, .36, 0, .09, c, a); for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) box(x - .56 + i * .225, y - .22 + j * .22, .075, .07, .09, .05 + z * (rnd(i * 7 + j + Math.floor(t * 9)) > .7 ? .14 : 0), c, a * .9) },
    clock: (x, y, c, a, z) => { box(x, y, .52, .52, 0, .12, c, a); const q = iso(x, y, .12), R = u * .42, sp = S.sum("hand", live ? .6 + Math.min(14, (L.inside || 0) / Math.max(1, L.sec || 1) / 20) : 0); g.beginPath(); g.ellipse(q[0], q[1], R, R * .5, 0, 0, 7); g.strokeStyle = rgba(c, .7); g.stroke(); line(g, [q, [q[0] + Math.cos(sp) * R * .85, q[1] + Math.sin(sp) * R * .42]], c, .95, 1.8); line(g, [q, [q[0] + Math.cos(sp / 12) * R * .5, q[1] + Math.sin(sp / 12) * R * .25]], c, .95, 2.4) },
  };
  const core = () => {                                       // сама программа: куб с портретом файла на крышке
    const h = .55 + (live ? Math.sin(t * 3) * .03 : 0), c = S.k ? S.c : "ice"; glow(g, ...iso(0, 0, .3), u * 1.7, c, .22 + (live ? .1 : 0)); box(0, 0, .78, .78, 0, h, c, .30);
    for (let r = 0; r < 12; r++) for (let q = 0; q < 12; q++) { const k = S.P[(r * 2) * PCOLS + q * 5], built = on >= 1 || S.k || rnd(r * 12 + q) < Math.max(on, clamp01(t * .5)); if (!built) continue; const [x, y] = iso(-.72 + q * .12, -.72 + r * .12, h), s = u * .085; g.fillStyle = rgba(c, cellA(k) * 1.35); g.beginPath(); g.moveTo(x, y); g.lineTo(x + s, y + s * .5); g.lineTo(x, y + s); g.lineTo(x - s, y + s * .5); g.fill() }
  };
  const order = [...Object.entries(ZONE).map(([k, v]) => [v[0] + v[1], k]), [0, "core"]].sort((a, b) => a[0] - b[0]);
  for (const [, k] of order) {
    if (k === "core") { core(); continue }
    const [x, y, name] = ZONE[k], z = S.z[k] || 0, was = cnt[k] ? 1 : 0, c = RISK[k] && z > .05 ? "warn" : z > .05 || was ? "ice" : "steel"; draw[k](x, y, c, .10 + on * .10 + was * .16 + z * .5, z);
    const right = x - y > 0, back = x + y < 0, q = iso(x + (Math.abs(x) > 2 ? Math.sign(x) * .75 : 0), y + (Math.abs(x) > 2 ? 0 : Math.sign(y) * .75)), al = right ? "left" : "right";
    const lx = q[0] + (right ? 1 : -1) * u * (back ? .62 : .50), ly = q[1] + (back ? -u * .30 : u * .34), nm = tr(name);
    const n = cnt[k] ? String(cnt[k]) : "";
    g.font = '600 14px Bahnschrift,"DIN Alternate","Segoe UI",sans-serif'; const w = n ? g.measureText(n).width + 7 : 0, nw = g.measureText(nm).width + 7;
    text(g, nm, right ? lx : lx - w, ly, .5 + was * .45, 14, "ice", al, 600);
    if (n) text(g, n, right ? lx + nw : lx, ly, .62, 13.5, "ice", al);
  }
  // стеклянный купол: программа заперта внутри
  const [ax, ay] = iso(0, 0), rx = u * 7.0, ry = u * 3.55; g.beginPath(); g.ellipse(ax, ay, rx * .93, ry * 1.36, 0, Math.PI * 1.03, Math.PI * 1.97); g.strokeStyle = rgba(S.k ? S.c : "ice", .16); g.lineWidth = 1.2; g.stroke();
  g.beginPath(); g.ellipse(ax, ay, rx * .905, ry * 1.31, 0, Math.PI * 1.10, Math.PI * 1.24); g.strokeStyle = rgba("ice", .10); g.lineWidth = 4; g.stroke();
  if (S.say && !S.k) { const [x, y] = ZONE[S.say.z] || [0, 0], a = Math.max(0, 1 - (t - S.say.t0) / 2.2), q = iso(x, y, 1.55), w = tr(ACT[S.say.a[2]] || S.say.a[2]), nm = S.say.a[3] || "";
    if (a > 0) { g.font = '600 13.5px Bahnschrift,"Segoe UI",sans-serif'; const wide = Math.max(g.measureText(w).width, g.measureText(nm.slice(0, 34)).width) + 22, X = Math.max(8, Math.min(W - wide - 8, q[0] - wide / 2)), Y = Math.max(92, q[1] - 34); g.globalAlpha = Math.min(1, a * 2.5); g.beginPath(); g.roundRect(X, Y, wide, nm ? 38 : 24, 7); g.fillStyle = "rgba(20,34,78,.96)"; g.fill(); g.strokeStyle = rgba(RISK[S.say.z] ? "warn" : "ice", .5); g.lineWidth = 1; g.stroke(); text(g, w, X + 11, Y + 12.5, 1, 13.5, "ice", "left", 600); if (nm) text(g, nm.slice(0, 34), X + 11, Y + 27, .65, 12); g.globalAlpha = 1 } }
};
// ---------- Песочница: рабочий стол чистой Windows. Экран включается, на столе появляются приманки, файл клетка за клеткой переходит внутрь
// и открывается там окном, дальше виден настоящий снимок экрана. В конце шторка сравнивает: слева как было, справа как стало
function sbWall(w, h){                                    // обои рисуем один раз на размер: лепестки света из нижнего края
  const k = Math.min(2, window.devicePixelRatio || 1), c = document.createElement("canvas"); c.width = Math.max(1, w * k); c.height = Math.max(1, h * k);
  const g = c.getContext("2d"); g.scale(k, k);
  const sky = g.createLinearGradient(0, 0, w * .3, h); sky.addColorStop(0, "#0E1C4A"); sky.addColorStop(.55, "#16337F"); sky.addColorStop(1, "#0B1740"); g.fillStyle = sky; g.fillRect(0, 0, w, h);
  const cx = w * .60, cy = h * 1.02, R = h * .84;
  const halo = g.createRadialGradient(cx, cy, 0, cx, cy, R * 1.25); halo.addColorStop(0, "rgba(96,150,255,.42)"); halo.addColorStop(1, "rgba(60,110,240,0)"); g.fillStyle = halo; g.fillRect(0, 0, w, h);
  for (const [u, len, wide] of [[-1.42, .80, .30], [1.42, .80, .30], [-1.06, .95, .32], [1.06, .95, .32], [-.70, 1.02, .32], [.70, 1.02, .32], [-.34, 1.04, .30], [.34, 1.04, .30], [0, 1, .27]]) {
    const L = R * len, B = R * wide;
    g.save(); g.translate(cx, cy); g.rotate(u);
    const f = g.createLinearGradient(-B, 0, B, -L); f.addColorStop(0, "rgba(18,42,134,.94)"); f.addColorStop(.55, "rgba(42,90,206,.90)"); f.addColorStop(1, "rgba(132,178,250,.92)");
    g.shadowColor = "rgba(4,10,40,.55)"; g.shadowBlur = h * .06; g.fillStyle = f;
    g.beginPath(); g.moveTo(0, 0); g.bezierCurveTo(-B * 1.25, -L * .35, -B * .95, -L * .95, 0, -L); g.bezierCurveTo(B * .55, -L * .80, B * .80, -L * .35, 0, 0); g.fill();
    g.shadowBlur = 0; g.strokeStyle = "rgba(190,214,255,.34)"; g.lineWidth = 1; g.beginPath(); g.moveTo(0, -L); g.bezierCurveTo(B * .55, -L * .80, B * .80, -L * .35, 0, 0); g.stroke();
    g.restore();
  }
  return c;
}
const rr = (g, x, y, w, h, r) => { g.beginPath(); g.roundRect(x, y, w, h, r) };
function sbLogo(g, x, y, q, a, wave){                     // четыре квадрата; wave — волна света при загрузке
  [[0, 0], [1, 0], [1, 1], [0, 1]].forEach(([i, j], n) => { g.globalAlpha = a * (wave == null ? 1 : .45 + .55 * Math.max(0, Math.cos(wave - n * Math.PI / 2)));
    const f = g.createLinearGradient(x - q, y - q, x + q, y + q); f.addColorStop(0, "#A9DBFF"); f.addColorStop(1, "#3C86FF"); g.fillStyle = f;
    rr(g, x + (i ? q * .06 : -q * 1.0), y + (j ? q * .06 : -q * 1.0), q * .94, q * .94, q * .1); g.fill() });
  g.globalAlpha = 1;
}
function sbIcon(g, kind, x, y, u, p){                     // приманка на столе: значок и подпись; p — появление 0…1
  if (p <= 0) return;
  const k = .6 + .4 * smooth(p) + Math.sin(clamp01(p) * Math.PI) * .10;
  g.save(); g.globalAlpha = clamp01(p * 1.6); g.translate(x, y); g.scale(k, k); g.shadowColor = "rgba(3,8,30,.45)"; g.shadowBlur = u * .25; g.shadowOffsetY = u * .06;
  if (kind === 0) { g.fillStyle = "#E3A63A"; rr(g, -u * .5, -u * .40, u * .46, u * .3, u * .06); g.fill(); g.fillStyle = "#F7CF6B"; rr(g, -u * .5, -u * .28, u, u * .68, u * .07); g.fill() }
  if (kind === 1) { g.fillStyle = "#F2F6FF"; rr(g, -u * .48, -u * .38, u * .96, u * .76, u * .07); g.fill(); g.shadowBlur = 0; g.fillStyle = "#8EC3FF"; g.fillRect(-u * .40, -u * .30, u * .80, u * .60);
    g.fillStyle = "#2F7A5B"; g.beginPath(); g.moveTo(-u * .40, u * .30); g.lineTo(-u * .12, -u * .08); g.lineTo(u * .10, u * .16); g.lineTo(u * .22, u * .04); g.lineTo(u * .40, u * .30); g.fill(); g.fillStyle = "#FFE08A"; g.beginPath(); g.arc(u * .22, -u * .14, u * .08, 0, 7); g.fill() }
  if (kind === 2) { g.strokeStyle = "#FFD57A"; g.lineWidth = u * .13; g.beginPath(); g.arc(-u * .22, -u * .02, u * .19, 0, 7); g.stroke(); g.beginPath(); g.moveTo(-u * .03, -u * .02); g.lineTo(u * .46, -u * .02); g.moveTo(u * .26, -u * .02); g.lineTo(u * .26, u * .20); g.moveTo(u * .42, -u * .02); g.lineTo(u * .42, u * .16); g.stroke() }
  if (kind === 3) { g.fillStyle = "#8A5A3C"; rr(g, -u * .5, -u * .34, u, u * .72, u * .12); g.fill(); g.shadowBlur = 0; g.fillStyle = "#B47A52"; rr(g, -u * .5, -u * .22, u, u * .60, u * .12); g.fill(); g.fillStyle = "#6E4329"; rr(g, u * .16, -u * .04, u * .36, u * .24, u * .08); g.fill(); g.fillStyle = "#FFD57A"; g.beginPath(); g.arc(u * .29, u * .08, u * .055, 0, 7); g.fill() }
  g.restore();
  g.save(); g.shadowColor = "rgba(3,8,30,.9)"; g.shadowBlur = 4; text(g, tr(["Документы", "Фото", "Пароли", "Кошелёк"][kind]), x, y + u * .74, clamp01(p * 2 - .8) * .95, Math.max(9.5, u * .30), "ice", "center"); g.restore();
}
Scenes.sandbox = (g, W, H, t, S) => {
  const L = S.l, been = L.been || [], st = S.k ? "" : L.stage, run = L.run, past = k => S.k ? been.includes(k) : been.includes(k) || st === k;
  if (run && been.includes("run") && (!S.ask || t - S.ask > 4 && !S.k || S.k && !S.fin)) {
    S.ask = t; if (S.k) S.fin = 1;
    api("/api/sandbox_shot?run=" + encodeURIComponent(run)).then(r => { if (!r.jpg) return; const i = new Image(); i.onload = () => { S.img = i; stageWake(1.4) }; i.src = "data:image/jpeg;base64," + r.jpg }).catch(() => {});
  }
  const small = W < 640, top = small ? 78 : 96, foot = small ? 26 : 40, w = Math.min(W * (small ? .66 : .60), (H - top - foot) * 1.68), h = w / 1.68, x = small ? W - w - 16 : W * .58 - w / 2 + 20, y = top + Math.max(0, (H - top - foot - h) / 2), R = Math.min(12, w * .02);
  const on = S.ease("on", past("prepare") || past("run") || S.k && been.includes("open") ? 1 : 0, 1.5), boot = st === "open" ? S.ease("boot", 1, 2) : 0, dec = S.ease("dec", past("prepare") || past("run") ? 1 : 0, .55), go = S.ease("go", past("run") ? 1 : 0, .62), pic = S.img ? S.ease("pic", 1, 1.6) : 0;
  const name = String(S.j?.target || "").split(/[\\/]/).pop(), short = (s, n) => s.length > n ? s.slice(0, n - 1) + "…" : s, tone = S.k ? S.c : "ice";
  if (!S.wall || S.wallW !== Math.round(w)) { S.wall = sbWall(w, h); S.wallW = Math.round(w) }

  // свет экрана на стене и сам экран
  glow(g, x + w / 2, y + h / 2, w * .86, S.k ? S.c : "steel", .05 + .19 * Math.max(on, boot * .4) + .05 * S.k);
  g.save(); g.shadowColor = "rgba(0,2,14,.8)"; g.shadowBlur = 34; g.shadowOffsetY = 14; g.fillStyle = "#050A1A"; rr(g, x - 7, y - 7, w + 14, h + 14, R + 6); g.fill(); g.restore();
  g.strokeStyle = rgba(tone, .16 + .16 * on + .55 * S.k); g.lineWidth = 1 + S.k; rr(g, x - 7, y - 7, w + 14, h + 14, R + 6); g.stroke();
  const u = Math.max(17, h * .098), tb = Math.max(17, h * .078), aw = w * .46, ah = h * .52, ax = x + w * .36, ay = y + h * .17, wt = Math.max(13, h * .055);
  const desk = app => {
    g.drawImage(S.wall, x, y, w, h);
    for (let i = 0; i < 4; i++) sbIcon(g, i, x + u * 1.15 + (i > 2 ? 0 : 0), y + u * .95 + i * u * 1.78 * Math.min(1, (h - tb) / (u * 7.6)), u, clamp01(dec * 4.6 - i));
    if (app > 0) {                                       // окно запущенного файла: его же клетки
      g.save(); g.globalAlpha = app; g.shadowColor = "rgba(2,6,26,.65)"; g.shadowBlur = 22; g.shadowOffsetY = 8; g.fillStyle = "#0C1636"; rr(g, ax, ay, aw, ah, 7); g.fill(); g.restore();
      g.fillStyle = `rgba(28,44,96,${app})`; rr(g, ax, ay, aw, wt, [7, 7, 0, 0]); g.fill();
      text(g, short(name, Math.floor(aw / 9)), ax + 9, ay + wt / 2 + .5, .9 * app, Math.max(9.5, wt * .55));
      for (let i = 0; i < 3; i++) { g.fillStyle = rgba("ice", .45 * app); g.beginPath(); g.arc(ax + aw - 10 - i * 11, ay + wt / 2, 2.4, 0, 7); g.fill() }
    }
    g.fillStyle = "rgba(10,18,48,.78)"; g.fillRect(x, y + h - tb, w, tb); g.fillStyle = "rgba(207,224,255,.12)"; g.fillRect(x, y + h - tb, w, 1);
    const ic = tb * .54, my = y + h - tb / 2, mx = x + w / 2 - ic * 2.4;
    sbLogo(g, mx, my, ic * .46, 1);
    ["#F7CF6B", "#5BB8FF", "#58D6A4"].forEach((c, i) => { g.fillStyle = c; g.globalAlpha = .9; rr(g, mx + ic * (1.55 * (i + 1) - .42), my - ic * .42, ic * .84, ic * .84, ic * .2); g.fill() }); g.globalAlpha = 1;
    if (app > .5) { g.fillStyle = rgba("ice", app); rr(g, mx + ic * 1.55 * 4 - ic * .42, my - ic * .42, ic * .84, ic * .84, ic * .2); g.fill(); g.fillStyle = "#5BA8FF"; rr(g, mx + ic * 1.55 * 4 - ic * .2, y + h - 3, ic * .4, 2, 1); g.fill() }
    text(g, new Date().toTimeString().slice(0, 5), x + w - 10, my + .5, .85, Math.max(9.5, tb * .42), "ice", "right");
  };
  const shot = () => { const i = S.img, z = Math.min(w / i.width, h / i.height), iw = i.width * z, ih = i.height * z; g.fillStyle = "#060C20"; g.fillRect(x, y, w, h); g.drawImage(i, x + (w - iw) / 2, y + (h - ih) / 2, iw, ih) };
  const land = smooth(go * 2.2 - 1.1);
  g.save(); rr(g, x, y, w, h, R); g.clip(); g.fillStyle = "#060C20"; g.fillRect(x, y, w, h);
  if (on < 1) {                                          // загрузка: логотип и бегущие точки
    const a = (1 - on) * Math.max(boot, st === "prepare" ? 1 : 0), q = h * .085; sbLogo(g, x + w / 2, y + h * .44, q, a || .10 * (1 - on), a ? t * 2.4 : null);
    if (a) for (let i = 0; i < 5; i++) { const v = (t * .55 + i * .085) % 1, p = v < .5 ? 2 * v * v * 1.0 : 1 - Math.pow(2 - 2 * v, 2) / 2, n = p * Math.PI * 2 - Math.PI / 2; g.fillStyle = rgba("ice", a * .9 * Math.sin(v * Math.PI)); g.beginPath(); g.arc(x + w / 2 + Math.cos(n) * q * .42, y + h * .70 + Math.sin(n) * q * .42, Math.max(1.3, q * .055), 0, 7); g.fill() }
  }
  if (on > 0) {
    g.globalAlpha = 1; g.save(); if (on < 1) { const r = Math.hypot(w, h) * smooth(on); g.beginPath(); g.arc(x + w / 2, y + h * .44, Math.max(1, r), 0, 7); g.clip() }
    desk(land);
    g.restore();
    if (pic) { g.globalAlpha = pic; shot(); g.globalAlpha = 1 }
  }
  if (st === "judge") {                                  // шторка: слева стол, каким он был до запуска, справа — каким стал
    const X = x + w * (.5 + .36 * Math.sin(t * .9));
    g.save(); g.beginPath(); g.rect(x, y, X - x, h); g.clip(); desk(0); g.restore();
    g.fillStyle = "#EAF2FF"; g.fillRect(X - 1, y, 2, h); g.save(); g.shadowColor = "rgba(3,8,30,.6)"; g.shadowBlur = 10; g.beginPath(); g.arc(X, y + h * .5, 13, 0, 7); g.fill(); g.restore();
    g.fillStyle = "#16337F"; for (const d of [-1, 1]) { g.beginPath(); g.moveTo(X + d * 8, y + h * .5); g.lineTo(X + d * 3, y + h * .5 - 4.5); g.lineTo(X + d * 3, y + h * .5 + 4.5); g.fill() }
    for (const [s, al, d] of [[tr("Было"), "right", -1], [tr("Стало"), "left", 1]]) { g.font = '600 13px Bahnschrift,"Segoe UI",sans-serif'; const m = g.measureText(s).width + 18, bx = d < 0 ? X - 12 - m : X + 12; g.fillStyle = "rgba(6,12,32,.82)"; rr(g, bx, y + 10, m, 24, 7); g.fill(); text(g, s, bx + 9, y + 22.5, 1, 13, "ice", "left", 600) }
  }
  g.restore();

  // сам файл: стоит слева целиком и ждёт, после запуска клетки дугой уходят в окно на столе
  const s = Math.min(small ? 3.4 : 7, (x - (small ? 20 : 70)) / 24), fw = 24 * s, fx = Math.max(small ? 10 : 26, (x - 7 - fw) / 2), fy = y + h / 2 - fw / 2, cw = (aw - 16) / 24, ch = (ah - wt - 14) / 24, wait = Math.sin(t * 1.6) * .10;
  const cover = Math.max(pic, st === "judge" ? 1 : 0);
  if (go < 1) glow(g, fx + fw / 2, fy + fw / 2, fw * .95, "steel", .16 * (1 - go));
  sheet(g, S, fx, fy, s, (i, c, q, r) => {
    const p = smooth(go * 1.75 - rnd(i) * .55 - (1 - q / 24) * .20);
    if (p >= 1) return {a: .16};
    if (p <= 0) return {a: 1.35 + wait};
    const tx = ax + 8 + q * cw - fx - q * s, ty = ay + wt + 7 + r * ch - fy - r * s;
    return {a: 1.5 - .3 * p, dx: tx * p, dy: ty * p - Math.sin(p * Math.PI) * h * (.10 + rnd(i + 5) * .16)};
  }, 24, 24);
  if (land > 0 && cover < 1) {                           // дошедшие клетки собираются в окне
    const z = Math.min(cw, ch);
    g.save(); rr(g, ax, ay + wt, aw, ah - wt, 7); g.clip();
    for (let r = 0; r < 24; r++) for (let q = 0; q < 24; q++) { const i = r * 24 + q, p = smooth(go * 1.75 - rnd(i) * .55 - (1 - q / 24) * .20); if (p >= .98) cell(g, S.P[r * PCOLS + Math.floor(q * PCOLS / 24)], ax + 8 + q * cw + (cw - z) / 2, ay + wt + 7 + r * ch + (ch - z) / 2, z, (1.6 + .5 * Math.sin(t * 3 - r * .4)) * (1 - cover)) }
    g.restore();
  }
  if (name) text(g, short(name, small ? 14 : 26), fx + fw / 2, fy + fw + 18, .45 + .4 * (1 - go), small ? 11 : 13, "ice", "center");
  const names = L.names || [];
  if (st === "run" && names.length && !small) text(g, short(names.join("   "), Math.floor(w / 7.5)), x + w / 2, y + h + 25, .72, 13, "ice", "center");
};
// всё остальное (сканеры, которых нет в списке): портрет и луч
Scenes.other = (g, W, H, t, S) => {
  const s = Math.min(11, W * .7 / 48, (H - 130) / 24), x = W / 2 - 24 * s, y = H / 2 + 30 - 12 * s, p = S.k ? -9 : (t * .25 % 1.1) * 24;
  sheet(g, S, x, y, s, (i, c, q, r) => ({a: .7 + 1.4 * Math.max(0, 1 - Math.abs(r - p) / 2.5), col: S.k ? S.c : "ice"}));
};

// ============================================================ окно
let STAGE = null;
async function loadPortrait(j){
  const key = j.batch || j.id;
  if (!PORTRAIT[key]) try {
    const r = await api("/api/portrait?id=" + encodeURIComponent(j.id));
    if (/^([0-3]\d){1536}$/.test(r.cells || "")) {
      const old = Object.keys(PORTRAIT); if (old.length > 20) delete PORTRAIT[old[0]];
      PORTRAIT[key] = Array.from({length: PCOLS * PROWS}, (_, i) => ({k: +r.cells[i * 2], d: +r.cells[i * 2 + 1]}));
    }
  } catch {}                                             // папка или файл уже удалён: ровная сетка, и подписи «так устроен файл» нет
  if (STAGE?.key === key) { STAGE.S.P = PORTRAIT[key] || Array.from({length: PCOLS * PROWS}, () => ({k: 2, d: 3})); stageUpdate() }
}
function openStage(id){
  const j = openJobs.find(x => x.id === id); if (!j || STAGE?.id === id) return;
  if (!STAGE) {
    document.querySelectorAll(".stg-back.out").forEach(x => x.remove());
    const w = document.createElement("div"); w.className = "stg-back";
    w.innerHTML = `<div class="stg" role="dialog" aria-modal="true" aria-labelledby="stgName"><div class="stg-scene"><canvas aria-hidden="true"></canvas>
      <div class="stg-head"><h3 id="stgName"></h3><p class="stg-now" aria-live="polite"></p></div><div class="stg-time" id="stgTime"></div><div class="stg-tip" hidden></div><div class="stg-vol"></div>
      <button class="stg-x" data-stg-x aria-label="Закрыть">✕</button></div><ol class="stg-steps"></ol><div class="stg-body"><div class="stg-how"></div><div class="stg-ask" aria-live="polite"></div><div class="stg-det"></div></div><div class="stg-rail" role="tablist"></div></div>`;
    STAGE = {w, prev: document.activeElement, cv: w.querySelector("canvas"), html: {}};
    w.addEventListener("click", e => {
      if (STAGE?.w !== w) return;
      const r = e.target.closest("[data-stg-go]");
      if (r) return openStage(r.dataset.stgGo);
      if (e.target.closest("[data-stg-ask]")) return stageAsk(STAGE.id);
      if (e.target.closest("[data-stg-chat]")) return stageChat(STAGE.id);
      if (e.target === w || e.target.closest("[data-stg-x]")) closeStage();
    });
    STAGE.key_ = e => {
      if (document.querySelector(".mdl-back:not([hidden])")) return;         // поверх открыт вопрос: клавиши его
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeStage() }
      if ((e.key === "ArrowRight" || e.key === "ArrowLeft") && !e.target.closest?.("pre,input,textarea")) { const L = stageRows(), i = L.findIndex(x => x.id === STAGE.id); if (L.length > 1) { e.preventDefault(); openStage(L[(i + (e.key === "ArrowRight" ? 1 : -1) + L.length) % L.length].id) } }
      if (e.key === "Tab") { const b = [...w.querySelectorAll("button,input,summary,a[href],a[data-link],[tabindex='0']")].filter(x => x.offsetParent), i = b.indexOf(document.activeElement); if (b.length) { e.preventDefault(); b[(i + (e.shiftKey ? -1 : 1) + b.length) % b.length].focus() } }
    };
    w.addEventListener("input", e => { if (e.target.matches("[data-vol]")) setVolume(+e.target.value) });
    w.addEventListener("click", e => { if (e.target.closest("[data-mute]")) { const v = volNow(); setVolume(v ? 0 : VOL_WAS || 30); if (v) VOL_WAS = v } });
    document.addEventListener("keydown", STAGE.key_, true);
    STAGE.cv.addEventListener("pointermove", e => { if (STAGE?.w !== w) return; const b = STAGE.cv.getBoundingClientRect(); STAGE.mouse = [e.clientX - b.left, e.clientY - b.top]; stageWake(1.2) });
    STAGE.cv.addEventListener("pointerleave", () => { if (STAGE?.w !== w) return; STAGE.mouse = null; stageWake(1.2) });
    STAGE.ro = new ResizeObserver(() => { if (STAGE?.w === w) stageWake(.3) }); STAGE.ro.observe(STAGE.cv);
    STAGE.tick = setInterval(stageTime, 500);
    document.body.appendChild(w);
    w.querySelector("[data-stg-x]").focus();
  }
  STAGE.id = id; STAGE.key = j.batch || j.id; STAGE.html = {};
  STAGE.S = {P: PORTRAIT[STAGE.key] || Array.from({length: PCOLS * PROWS}, () => ({k: 2, d: 0})), j, l: j.live || {}, m: {}, t0: performance.now(), k: j.status === "running" ? 0 : 1, c: "ice", hits: [],
    ease(n, to, sp){ this.m[n] ??= to; return this.m[n] = Math.abs(to - this.m[n]) < .002 ? to : lerp(this.m[n], to, Math.min(1, this.dt * sp)) },
    pop(n, to){ this.m[n] ??= this.k ? to : 0; return this.m[n] = Math.min(to, this.m[n] + this.dt * 2.6) },
    sum(n, v){ return this.m[n] = (this.m[n] || 0) + v * this.dt }};
  STAGE.w.querySelector(".stg-body").scrollTop = 0;
  loadPortrait(j).then(() => stageWake(3));
  stageUpdate(); stageWake(3);
  STAGE.w.querySelector(".stg-rail .on")?.scrollIntoView({block: "nearest", inline: "nearest"});
}
// ---------- громкость Sandbox: меняет только её звук, остальные программы не трогает
let VOL_WAS = 0, VOL_T = 0;
const volNow = () => CFG?.sandbox_volume ?? 30;
const volHtml = () => `<button data-mute></button><input type="range" min="0" max="100" step="1" data-vol aria-label="Громкость Sandbox"><output></output>`;
function drawVolume(){
  const b = STAGE?.w.querySelector(".stg-vol"), r = b?.querySelector("[data-vol]"); if (!r) return;
  const v = volNow(), m = b.querySelector("[data-mute]"), t = v ? "Выключить звук Sandbox" : "Включить звук Sandbox";
  if (+r.value !== v || !r.style.getPropertyValue("--v")) { r.value = v; r.style.setProperty("--v", v + "%") }
  if (m.title !== t || !m.firstChild) {
    m.title = t; m.setAttribute("aria-label", t);
    m.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9.5v5h3.5L12 18.500V5.500L7.500 9.500z"/>${v ? `<path d="M15.500 9a4.200 4.200 0 0 1 0 6M18 6.500a7.800 7.800 0 0 1 0 11"/>` : `<path d="m16 9.500 5 5m0-5-5 5"/>`}</svg>`;
  }
  b.querySelector("output").textContent = v ? v + "%" : "без звука";
}
function setVolume(v){
  CFG.sandbox_volume = v; drawVolume();
  clearTimeout(VOL_T); VOL_T = setTimeout(() => api("/api/config", {sandbox_volume: v}).catch(e => toast("Громкость не сохранилась", e.message, "bad")), 90);
}
function closeStage(){
  if (!STAGE) return;
  const {w, prev, ro, tick, key_, raf} = STAGE; STAGE = null;
  cancelAnimationFrame(raf); clearInterval(tick); ro.disconnect(); document.removeEventListener("keydown", key_, true);
  w.classList.add("out"); setTimeout(() => w.remove(), 160);
  (prev?.isConnected ? prev : document.querySelector(".scanrows [data-det]"))?.focus?.();
}
const stageRows = () => { const j = openJobs.find(x => x.id === STAGE?.id); return j?.batch ? (batches[j.batch]?.jobs || [j.id]).map(i => openJobs.find(x => x.id === i)).filter(Boolean) : j ? [j] : [] };
function put(sel, key, html){                              // не перерисовываем то, что не изменилось: иначе сбивались бы прокрутка и раскрытые списки
  if (STAGE.html[key] === html) return;
  STAGE.html[key] = html; STAGE.w.querySelector(sel).innerHTML = html;
}
function stageTime(){
  if (!STAGE) return;
  const j = openJobs.find(x => x.id === STAGE.id); if (!j) return closeStage();
  const run = j.status === "running", s = leftOf(j), sec = Math.max(0, Math.round(((run ? Date.now() : new Date(j.finished || Date.now())) - new Date(j.started)) / 1000));
  const clock = `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, "0")}`;
  put("#stgTime", "time", run ? (s == null ? `<b>${clock}</b><span>идёт</span>` : `<b>${esc(leftText(s).replace("осталось ", ""))}</b><span>${s < 3 ? "" : "осталось"}</span>`) : `<b>${clock}</b><span>заняло</span>`);
  if (run) put(".stg-rail", "rail", railHtml());
}
function railHtml(){
  const L = stageRows(); if (L.length < 2) return "";
  return L.map(r => `<button role="tab" aria-selected="${r.id === STAGE.id}" class="${r.id === STAGE.id ? "on" : ""}" data-stg-go="${esc(r.id)}"><span class="dot ${r.status === "running" ? "run" : r.verdict?.[0] || ""}"></span><span>${esc(r.tool_name.replace(/ \(.*\)$/, ""))}</span></button>`).join("");
}
// ---------- «Спросить у ИИ»: агент читает итог одного этого сканера и объясняет, что он сказал и почему
const ASKJ = {};                                         // проверка → {status, steps, answer, error, job}
function askHtml(j){
  if (j.status === "running") return "";
  const d = ASKJ[j.id];
  if (!d) return `<button class="small" data-stg-ask>✦ Спросить у ИИ, что это значит</button>`;
  if (d.status === "running") return `<div class="stg-ai"><b>ИИ читает итог этого сканера</b>${vdTrace(d.steps, true, d.t0)}</div>`;
  if (d.status === "error") return `<div class="stg-ai"><p>ИИ не ответил: ${esc(d.error || "ошибка")}.</p><button class="small" data-stg-ask>Попробовать ещё раз</button></div>`;
  return `<div class="stg-ai"><b>Что говорит ИИ</b><div class="stg-ans">${aiMd(d.answer)}</div><div class="row-tools"><button class="small" data-stg-chat>Спросить ещё</button><button class="small ghost" data-stg-ask>Ответить заново</button></div></div>`;
}
async function stageAsk(id){
  if (ASKJ[id]?.status === "running") return;
  if (!AI.cfg) await aiLoadCfg();
  if (!AI.cfg?.enabled) { closeStage(); return aiOpen(true) }        // агент не подключён: сразу его настройка
  const d = ASKJ[id] = {status: "running", steps: [], t0: Date.now()}, show = () => { if (STAGE?.id === id) stageUpdate() };
  show();
  try {
    d.job = (await api("/api/ai/ask", {kind: "verdict", scope: "scanner", jobs: [id]})).id;
    for (let fails = 0; ;) {
      await new Promise(r => setTimeout(r, 1000));
      let r;
      try { r = await api("/api/ai/job?id=" + d.job) } catch (e) { if (++fails > 8) throw new Error("ScanHub перезапустился посреди ответа"); continue }
      d.steps = r.steps || [];
      if (r.status !== "running") { Object.assign(d, {status: r.status === "done" ? "done" : "error", answer: r.answer, error: r.error}); break }
      show();
    }
  } catch (e) { Object.assign(d, {status: "error", error: e.message}) }
  show();
}
function stageChat(id){
  const d = ASKJ[id], j = openJobs.find(x => x.id === id); if (!d?.answer || !j) return;
  AI.chatId = null; AI.chatTitle = "";
  AI.ctx = {job: d.job, title: `${j.tool_name}: ${String(j.target || "").split("\\").filter(Boolean).pop() || "проверка"}`, scope: "check"};
  AI.msgs = [{role: "assistant", content: d.answer, verdict: true}];
  closeStage(); aiOpen();
}
function stageUpdate(){
  if (!STAGE) return;
  const j = openJobs.find(x => x.id === STAGE.id); if (!j) return closeStage();
  const S = STAGE.S, run = j.status === "running", v = j.verdict?.[0]; S.j = j; S.l = j.live || {};
  if (!run) S.c = TONE[v] || "mute";
  put("#stgName", "name", esc(j.tool_name));
  put(".stg-vol", "vol", run && j.tool === "sandbox" ? volHtml() : ""); if (run && j.tool === "sandbox") drawVolume();
  put(".stg-now", "now", run ? esc(nowText(j)) : `<span class="stg-v ${TONE[v] || ""}">${esc(v === "error" ? `Не получилось: ${j.verdict[1]}` : j.verdict?.[1] || "Готово")}</span>`);
  const st = stepsOf(j);
  STAGE.w.querySelector(".stg").classList.toggle("run", run);
  put(".stg-steps", "steps", st.length > 1 ? st.map(s => `<li class="${s.on ? "on" : s.was ? "was" : ""}">${esc(s.t)}</li>`).join("") : "");
  const det = detailsHtml(j), log = cleanLog(j.text);
  let body = "";
  if (run) {
    const acts = (S.l.acts || []).slice(-6).reverse();
    if (j.tool === "polygon" && acts.length) body = `<div class="stg-feed"><b>Последние поступки программы</b><ul>${acts.map(a => `<li><span>${esc(ACT[a[2]] || a[2])}</span>${a[3] ? `<code>${esc(a[3])}</code>` : ""}</li>`).join("")}</ul></div>`;
  }
  else body = det + (log ? `<details class="log"${det ? "" : " open"}><summary>Журнал проверки</summary><pre>${esc(log)}</pre></details>` : "");
  const tl = TOOLS.find(t => t.id === j.tool), ab = howHtml(tl) || (tl?.description ? `<p class="det-lead">${esc(tl.description)}</p>` : "");
  put(".stg-how", "how", ab);
  put(".stg-ask", "ask", askHtml(j)); STAGE.w.querySelector(".stg").classList.toggle("asked", !run && !!ASKJ[j.id]);
  const cnt = countText(j);
  const seats = !run && {metadefender: "Каждое кольцо — отдельный антивирус. Наведи мышь, чтобы узнать какой.", virustotal: "Каждое место в зале — отдельный антивирус. Наведи мышь, чтобы узнать какой."}[j.tool];
  put(".stg-det", "body", (cnt ? `<p class="stg-count">${cnt}</p>` : "") + (seats && j.details?.some(d => d.engines?.length) ? `<p class="stg-hint">${seats}</p>` : "") + body + (!PORTRAIT[STAGE.key] ? "" : `<p class="stg-legend"><i class="l0"></i>пусто<i class="l1"></i>текст<i class="l2"></i>код и данные<i class="l3"></i>сжатое — так устроен этот файл внутри</p>`));
  put(".stg-rail", "rail", railHtml());
  stageTime(); stageWake(run ? 2 : 3);
}
// рисование: не чаще 30 кадров в секунду; останавливается само, когда смотреть не на что
function stageWake(sec){ if (!STAGE) return; STAGE.till = Math.max(STAGE.till || 0, performance.now() + sec * 1000); if (!STAGE.raf) STAGE.raf = requestAnimationFrame(stageFrame) }
function stageFrame(now){
  if (!STAGE) return;
  STAGE.raf = 0;
  const {cv, S} = STAGE, run = S.j.status === "running", still = calm();
  const draw = now - (STAGE.drawn || 0) > 31;
  if (draw) {
    const W = cv.clientWidth, H = cv.clientHeight, dpr = Math.min(1.5, devicePixelRatio || 1);
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr) }
    S.dt = Math.min(.1, (now - (STAGE.drawn || now)) / 1000) || .033; STAGE.drawn = now;
    if (!run) S.k = still ? 1 : Math.min(1, S.k + S.dt * 1.6);
    if (still) S.dt = 1;
    const g = cv.getContext("2d"), t = still ? 1.3 : (now - S.t0) / 1000;
    g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, H);
    S.say = still ? null : S.say;
    try { (Scenes[S.j.tool] || Scenes.other)(g, W, H, t, S) } catch (e) { if (!STAGE.err) { STAGE.err = 1; console.error("сцена", S.j.tool, e) } }
    const tip = STAGE.w.querySelector(".stg-tip"), m = STAGE.mouse, h = m && S.hits.map(q => [q.far(...m), q]).filter(q => q[0] < 15).sort((a, b) => a[0] - b[0])[0]?.[1];
    tip.hidden = !h;
    if (h) {
      const html = `<b data-noi18n>${esc(h.t)}</b>${h.from ? `<span>${esc(h.from)}</span>` : ""}<span class="${h.c}">${esc(h.said)}</span>${h.name ? `<code>${esc(h.name)}</code>` : ""}`;
      if (tip._h !== html) { tip._h = html; tip.innerHTML = html }
      const w2 = tip.offsetWidth / 2 + 8, up = h.y - tip.offsetHeight - 8;
      tip.style.transform = `translate(${Math.round(Math.max(w2, Math.min(W - w2, h.x)))}px,${Math.round(up < 8 ? h.y + 22 : up)}px) translateX(-50%)`;
    }
    if ((h?.t || "") !== (S.hot || "")) { S.hot = h?.t || ""; if (still) STAGE.redo = 1 }
  }
  if (STAGE.redo) { STAGE.redo = 0; STAGE.raf = requestAnimationFrame(stageFrame) }
  else if (!document.hidden && (!draw || !still && (run || now < STAGE.till))) STAGE.raf = requestAnimationFrame(stageFrame);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) stageWake(1) });
