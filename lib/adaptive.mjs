// 自适应选路：**直连能行就直连，直连不行/明显更慢才加速**，并且**同一域名不反复换链路**。
//
// 为什么需要它（本机实测出来的三件事）：
//   1) 现状是「受管域名一律加速」。但实测这 9 个域名直连大多能通，只是慢
//      （github.com 12s、steamcommunity.com 7.7s、openrouter.ai 7.2s；经加速器只要 0.6~3.9s）。
//      一律加速 = 把本来正常的流量塞进 MITM，多一层风险却不多一分收益。
//   2) 引擎的选路是**每条连接都重赛一次**（raceList 谁先握手谁赢），浏览器一开就是 6~20 条连接，
//      同一个站点会在几秒内被分到不同出口 IP —— 风控/会话最容易栽在这上面。
//      ⇒ 这里给「域名 → 节点」加**粘滞 pin**：赢了就钉住一段时间，只有连续失败才换。
//   3) 反过来，某域名整池失败时必须**立刻**转加速，不能等下一个巡检周期。
//
// 两条判据刻意分开：
//   - 路由判据（direct / accelerate）：驻留期（dwell）+ 连续慢计数，防抖动；
//   - 链路判据（pin 的 ip+sni）：TTL + 连续失败计数，防 IP 跳变。
//
// 纯函数全部导出（decideRoute / pinUsable / ...），`adaptive.selftest.mjs` 只测这些、不碰网络。

import { verifyDomain, isBadResult } from './verify.mjs';

/** 自适应默认参数。配置项同名即可覆盖（见 normalizeOptions）。 */
export const ADAPTIVE_DEFAULTS = Object.freeze({
  enabled: true,
  intervalMin: 10,      // 巡检周期
  dwellMin: 20,         // 路由切换的最短驻留期（硬失败不受此限）
  sampleSize: 3,        // 每轮抽查的域名数（滚动覆盖全部）
  directGoodMs: 1500,   // 直连这么快 = 没必要加速
  directBadMs: 4000,    // 直连这么慢 = 值得加速（且加速确实更快）
  improveRatio: 0.6,    // 加速要快到这个比例以内才算「值得切」
  pinTtlMin: 30,        // 链路粘滞时长
  pinMaxFail: 2,        // 连续失败几次就解钉
  probeTimeoutMs: 12000,
});

const MIN = 60_000;

function clampNum(v, min, max, fallback) {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

/** 把插件 config 归一成运行参数。 */
export function normalizeOptions(cfg = {}) {
  const d = ADAPTIVE_DEFAULTS;
  return {
    enabled: cfg.adaptive !== false,
    intervalMin: clampNum(cfg.adaptiveIntervalMin, 2, 180, d.intervalMin),
    dwellMin: clampNum(cfg.adaptiveDwellMin, 1, 720, d.dwellMin),
    sampleSize: clampNum(cfg.adaptiveSampleSize, 1, 12, d.sampleSize),
    directGoodMs: clampNum(cfg.adaptiveDirectGoodMs, 200, 30000, d.directGoodMs),
    directBadMs: clampNum(cfg.adaptiveDirectBadMs, 500, 60000, d.directBadMs),
    improveRatio: clampNum(cfg.adaptiveImproveRatio, 0.1, 1, d.improveRatio),
    pinTtlMin: clampNum(cfg.adaptivePinTtlMin, 1, 1440, d.pinTtlMin),
    pinMaxFail: clampNum(cfg.adaptivePinMaxFail, 1, 10, d.pinMaxFail),
    probeTimeoutMs: clampNum(cfg.adaptiveProbeTimeoutMs, 2000, 30000, d.probeTimeoutMs),
  };
}

/**
 * 路由状态机（纯函数）。
 *
 * 输入：prev `{mode, since, slowStreak}`，sample `{directOk, directMs, accelOk, accelMs}`
 * 输出：`{mode, changed, reason, slowStreak}`
 *
 * 规则（顺序有意义）：
 *   A. 直连硬失败                    → **立刻**转加速（不等驻留期）
 *   B. 加速不可用而直连可用          → **立刻**回直连（加速器自己坏了，别拖累用户）
 *   C. 直连快且不劣于加速、且过了驻留期 → 回直连（「能直连就直连」）
 *   D. 直连明显慢且加速值得、连续两轮（或过了驻留期）→ 转加速
 *   其余保持不动 —— 宁可不切，也不要让链路来回跳。
 */
export function decideRoute(prev, sample, opts = ADAPTIVE_DEFAULTS, now = Date.now()) {
  const mode = prev?.mode === 'direct' ? 'direct' : 'accelerate';
  const since = Number(prev?.since) || 0;
  const dwellMs = (opts.dwellMin ?? ADAPTIVE_DEFAULTS.dwellMin) * MIN;
  const canFlip = since > 0 && now - since >= dwellMs;
  const directOk = sample?.directOk === true;
  const directMs = Number(sample?.directMs) || 0;
  const accelOk = sample?.accelOk === true;
  const accelMs = Number(sample?.accelMs) || 0;

  if (mode === 'direct') {
    if (!directOk) return { mode: 'accelerate', changed: true, reason: 'direct-failed', slowStreak: 0 };
    const badMs = opts.directBadMs ?? ADAPTIVE_DEFAULTS.directBadMs;
    const ratio = opts.improveRatio ?? ADAPTIVE_DEFAULTS.improveRatio;
    const worth = accelOk && accelMs > 0 && accelMs <= directMs * ratio;
    if (directMs > badMs && worth) {
      const streak = (Number(prev?.slowStreak) || 0) + 1;
      if (streak >= 2 || canFlip) {
        return { mode: 'accelerate', changed: true, reason: 'direct-slow', slowStreak: streak };
      }
      return { mode: 'direct', changed: false, reason: 'direct-slow-pending', slowStreak: streak };
    }
    return { mode: 'direct', changed: false, reason: 'direct-fine', slowStreak: 0 };
  }

  // mode === 'accelerate'
  if (!accelOk && directOk) return { mode: 'direct', changed: true, reason: 'accel-broken', slowStreak: 0 };
  const goodMs = opts.directGoodMs ?? ADAPTIVE_DEFAULTS.directGoodMs;
  const good = directMs > 0 && directMs <= goodMs;
  const notWorse = !accelOk || accelMs <= 0 || directMs <= accelMs;
  if (good && notWorse && canFlip) return { mode: 'direct', changed: true, reason: 'direct-good', slowStreak: 0 };
  return { mode: 'accelerate', changed: false, reason: accelOk ? 'accelerate-ok' : 'accelerate-unknown', slowStreak: 0 };
}

/** pin 是否还新鲜（TTL 内）。 */
export function pinUsable(pin, now = Date.now(), ttlMs = ADAPTIVE_DEFAULTS.pinTtlMin * MIN) {
  if (!pin || typeof pin.ip !== 'string' || pin.ip === '') return false;
  const at = Number(pin.at) || 0;
  if (at <= 0 || at > now) return false;
  return now - at < ttlMs;
}

/** 记录一次成功：同一节点只续期不重置起点，换节点才重开计时。 */
export function pinOnSuccess(pin, node, now = Date.now()) {
  if (!node || typeof node.ip !== 'string') return pin ?? null;
  const same = pin && pin.ip === node.ip && (pin.sni ?? 'real') === (node.sni ?? 'real')
    && (pin.sniValue ?? null) === (node.sniValue ?? null);
  return {
    ip: node.ip,
    sni: node.sni ?? 'real',
    ...(node.sniValue ? { sniValue: node.sniValue } : {}),
    at: same && pin?.at ? pin.at : now,
    fails: 0,
  };
}

/**
 * 记录一次失败：连续失败到阈值就解钉（返回 null），否则只累加计数。
 * 默认阈值 2 —— 一次失败可能只是长连接回收，不该立刻换 IP。
 */
export function pinOnFailure(pin, maxFail = ADAPTIVE_DEFAULTS.pinMaxFail) {
  if (!pin) return null;
  const fails = (Number(pin.fails) || 0) + 1;
  if (fails >= maxFail) return null;
  return { ...pin, fails };
}

/** 路由表：域名 → 状态。默认 accelerate（保持升级前行为，只有测出来才改成 direct）。 */
export class RouteTable {
  constructor(state = {}) {
    this.hosts = new Map();
    for (const [host, v] of Object.entries(state || {})) {
      if (!v || typeof v !== 'object') continue;
      this.hosts.set(String(host).toLowerCase(), {
        mode: v.mode === 'direct' ? 'direct' : 'accelerate',
        since: Number(v.since) || 0,
        slowStreak: Number(v.slowStreak) || 0,
        directMs: Number(v.directMs) || null,
        accelMs: Number(v.accelMs) || null,
        directOk: typeof v.directOk === 'boolean' ? v.directOk : null,
        accelOk: typeof v.accelOk === 'boolean' ? v.accelOk : null,
        at: Number(v.at) || 0,
      });
    }
  }

  static fromJson(raw) {
    return new RouteTable(raw && typeof raw === 'object' ? raw.hosts ?? raw : {});
  }

  toJson() {
    const hosts = {};
    for (const [k, v] of this.hosts) hosts[k] = v;
    return { version: 1, hosts };
  }

  get(host) { return this.hosts.get(String(host).toLowerCase()) ?? null; }

  /** 没测过的域名一律加速（避免「刚装上就全直连」造成回退）。 */
  modeFor(host) {
    const s = this.get(host);
    return s?.mode === 'direct' ? 'direct' : 'accelerate';
  }

  apply(host, sample, opts, now = Date.now()) {
    const key = String(host).toLowerCase();
    const prev = this.get(key) ?? { mode: 'accelerate', since: now, slowStreak: 0 };
    const decision = decideRoute(prev, sample, opts, now);
    const next = {
      mode: decision.mode,
      since: decision.changed || !prev.since ? now : prev.since,
      slowStreak: decision.slowStreak ?? 0,
      directMs: Number.isFinite(sample?.directMs) ? sample.directMs : null,
      accelMs: Number.isFinite(sample?.accelMs) ? sample.accelMs : null,
      directOk: sample?.directOk === true,
      accelOk: sample?.accelOk === true,
      at: now,
    };
    this.hosts.set(key, next);
    return { prev, next, decision };
  }
}

/**
 * 巡检器：周期性把「直连 vs 加速」各打一遍，喂给 RouteTable，并维护 pin。
 *
 * 两个探针复用同一段实现（verify.mjs 的 TLS+GET）：
 *   - 加速探针：打本机引擎端口、用我们的 CA 校验（顺带证明 CA/叶证书/竞速整条链通）；
 *   - 直连探针：直接打真实域名（系统 DNS + 系统信任链）＝「不用加速器时用户会得到什么」。
 */
export class AdaptiveRouter {
  /**
   * @param {{acc:any, log?:(level:string,msg:string)=>void,
   *          store?:{readJsonFile:Function,writeJsonFile:Function}}} deps
   */
  constructor(deps) {
    this.acc = deps.acc;
    this.log = deps.log ?? (() => {});
    this.store = deps.store ?? null;
    this.table = new RouteTable();
    this.pins = new Map();
    this.timer = null;
    this.firstTimer = null;
    this.cursor = 0;
    this.busy = false;
    this.lastTick = null;
    this.lastError = null;
    this.hydrated = false;
  }

  get opts() { return normalizeOptions(this.acc?.config ?? {}); }

  async start() {
    await this.hydrate();
    if (this.timer) return;
    const { enabled, intervalMin } = this.opts;
    if (!enabled) return;
    // 启动后先等 45s（等引擎/证书/节点池就绪），再进入周期巡检。
    this.firstTimer = setTimeout(() => {
      this.tick('startup').catch((e) => { this.lastError = String(e?.message ?? e); });
    }, 45_000);
    this.firstTimer.unref?.();
    this.timer = setInterval(() => {
      this.tick('interval').catch((e) => { this.lastError = String(e?.message ?? e); });
    }, intervalMin * MIN);
    this.timer.unref?.();
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    if (this.firstTimer) clearTimeout(this.firstTimer);
    this.timer = null;
    this.firstTimer = null;
  }

  async hydrate() {
    if (this.hydrated) return;
    this.hydrated = true;
    if (!this.store?.readJsonFile) return;
    try {
      const raw = await this.store.readJsonFile('adaptive', null);
      if (raw) this.table = RouteTable.fromJson(raw);
    } catch (e) {
      this.log('warn', `[adaptive] 读取历史路由失败，按默认加速处理：${e?.message ?? e}`);
    }
  }

  async persist() {
    if (!this.store?.writeJsonFile) return;
    try { await this.store.writeJsonFile('adaptive', this.table.toJson()); } catch (e) {
      this.log('warn', `[adaptive] 路由状态落盘失败：${e?.message ?? e}`);
    }
  }

  modeFor(host) { return this.table.modeFor(host); }

  /** 取可用 pin（TTL 内有效）。引擎在每条新连接上先问它。 */
  pinFor(host) {
    const key = String(host).toLowerCase();
    const pin = this.pins.get(key);
    if (!pin) return null;
    if (!pinUsable(pin, Date.now(), this.opts.pinTtlMin * MIN)) {
      this.pins.delete(key);
      return null;
    }
    return pin;
  }

  /** 一次成功中继：钉住它。只有 accelerate 模式需要粘滞。 */
  pinWin(host, node) {
    const key = String(host).toLowerCase();
    if (this.modeFor(key) !== 'accelerate') return;
    const next = pinOnSuccess(this.pins.get(key) ?? null, node, Date.now());
    if (next) this.pins.set(key, next);
  }

  /** 一次失败：累加到阈值就解钉（下一次连接重新竞速）。 */
  pinFail(host) {
    const key = String(host).toLowerCase();
    const prev = this.pins.get(key);
    if (!prev) return;
    const next = pinOnFailure(prev, this.opts.pinMaxFail);
    if (next) this.pins.set(key, next);
    else {
      this.pins.delete(key);
      this.log('info', `[adaptive] ${key} 的链路连续失败，已解钉并重新竞速`);
    }
  }

  clearPin(host) { this.pins.delete(String(host).toLowerCase()); }

  /** 直连探针：不走本机代理，按系统 DNS + 系统信任链访问真实域名。 */
  probeDirect(domain, opts) {
    return verifyDomain(domain, { host: domain, port: 443, ca: false, timeoutMs: opts.probeTimeoutMs });
  }

  /** 加速探针：打本机引擎端口，用我们自己的 CA 校验整条链。 */
  probeAccel(domain, opts) {
    const cfg = this.acc?.config ?? {};
    return verifyDomain(domain, {
      listenHost: cfg.listenHost ?? '127.0.0.2',
      listenPort: Number(cfg.listenPort) || 443,
      caPem: this.acc?.authority?.certPem,
      timeoutMs: opts.probeTimeoutMs,
    });
  }

  /** 一轮巡检：滚动抽查 sampleSize 个域名，逐个对比直连与加速。 */
  async tick(reason = 'interval') {
    if (this.busy) return null;
    const opts = this.opts;
    if (!opts.enabled) return null;
    const acc = this.acc;
    if (!acc?.engine?.listening || !acc?.authority?.certPem) return null;
    const domains = (acc.managedDomains?.() ?? []).filter((d) => typeof d === 'string' && d && !d.includes('*'));
    if (domains.length === 0) return null;

    const n = Math.max(1, Math.min(domains.length, opts.sampleSize));
    const batch = [];
    for (let i = 0; i < n; i += 1) batch.push(domains[(this.cursor + i) % domains.length]);
    this.cursor = (this.cursor + n) % domains.length;

    this.busy = true;
    const t0 = Date.now();
    const results = [];
    try {
      for (const host of batch) {
        const [direct, accel] = await Promise.all([
          this.probeDirect(host, opts).catch((e) => ({ ok: false, error: String(e?.message ?? e), ms: 0 })),
          this.probeAccel(host, opts).catch((e) => ({ ok: false, error: String(e?.message ?? e), ms: 0 })),
        ]);
        const sample = {
          directOk: !isBadResult(direct),
          directMs: Number(direct?.ms) || 0,
          accelOk: !isBadResult(accel),
          accelMs: Number(accel?.ms) || 0,
        };
        const { prev, next, decision } = this.table.apply(host, sample, opts, Date.now());
        results.push({ host, ...sample, mode: next.mode, reason: decision.reason, changed: decision.changed });
        if (decision.changed) {
          this.log('info', `[adaptive] ${host}: ${prev.mode} → ${next.mode}（${decision.reason}；`
            + `直连 ${sample.directOk ? `${sample.directMs}ms` : '失败'} / 加速 ${sample.accelOk ? `${sample.accelMs}ms` : '失败'}）`);
        }
        if (next.mode === 'direct') this.clearPin(host);
      }
      await this.persist();
      this.lastTick = { at: Date.now(), reason, ms: Date.now() - t0, results };
      return this.lastTick;
    } finally {
      this.busy = false;
    }
  }

  snapshot() {
    const hosts = {};
    for (const [k, v] of this.table.hosts) {
      const pin = this.pinFor(k);
      hosts[k] = { ...v, pin: pin ? { ip: pin.ip, sni: pin.sni ?? 'real', at: pin.at } : null };
    }
    return {
      enabled: this.opts.enabled,
      params: this.opts,
      lastTick: this.lastTick ? { at: this.lastTick.at, reason: this.lastTick.reason, ms: this.lastTick.ms } : null,
      lastError: this.lastError,
      hosts,
    };
  }
}
