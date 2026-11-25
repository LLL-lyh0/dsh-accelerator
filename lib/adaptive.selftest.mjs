// 自适应选路的纯逻辑自检（不联网、不启引擎）。
//
// 只测「决策是否按设计的规则变」，不测网络 —— 网络那半由 test/live-verify.mjs 覆盖。
// 任何一条失败 => 退出码 1（门禁语义：不能被吞）。

import {
  ADAPTIVE_DEFAULTS, normalizeOptions, decideRoute, pinUsable, pinOnSuccess, pinOnFailure, RouteTable,
} from './adaptive.mjs';

const MIN = 60_000;
const NOW = 1_800_000_000_000;
let failed = 0;
let total = 0;

function check(name, cond, detail = '') {
  total += 1;
  if (cond) { console.log(`PASS  ${name}`); return; }
  failed += 1;
  console.log(`FAIL  ${name}${detail ? `  ← ${detail}` : ''}`);
}

const opts = { ...ADAPTIVE_DEFAULTS };

// ── 1. 默认行为：没测过的域名 = 加速（保证升级不回归） ──
const table = new RouteTable();
check('未知域名默认 accelerate', table.modeFor('example.com') === 'accelerate');

// ── 2. 直连硬失败 → 立刻转加速（不看驻留期） ──
{
  const prev = { mode: 'direct', since: NOW - 1000, slowStreak: 0 };
  const d = decideRoute(prev, { directOk: false, directMs: 0, accelOk: true, accelMs: 800 }, opts, NOW);
  check('直连失败立刻转加速', d.mode === 'accelerate' && d.changed && d.reason === 'direct-failed');
}

// ── 3. 直连够快 → 保持直连（不再进 MITM） ──
{
  const prev = { mode: 'direct', since: NOW - 30 * MIN, slowStreak: 0 };
  const d = decideRoute(prev, { directOk: true, directMs: 700, accelOk: true, accelMs: 600 }, opts, NOW);
  check('直连够快保持直连', d.mode === 'direct' && !d.changed);
}

// ── 4. 直连慢但加速不值 → 仍留直连 ──
{
  const prev = { mode: 'direct', since: NOW - 30 * MIN, slowStreak: 0 };
  const d = decideRoute(prev, { directOk: true, directMs: 5000, accelOk: true, accelMs: 4500 }, opts, NOW);
  check('加速不够快就不切', d.mode === 'direct' && !d.changed);
}

// ── 5. 直连明显慢且加速值得：第一轮只记 streak，第二轮才切 ──
{
  const prev = { mode: 'direct', since: NOW - 5 * MIN, slowStreak: 0 };
  const s = { directOk: true, directMs: 9000, accelOk: true, accelMs: 1000 };
  const first = decideRoute(prev, s, opts, NOW);
  check('首轮慢：先不切（防抖动）', first.mode === 'direct' && !first.changed && first.slowStreak === 1);
  const second = decideRoute({ ...prev, slowStreak: first.slowStreak }, s, opts, NOW + 1000);
  check('连续两轮慢：转加速', second.mode === 'accelerate' && second.changed && second.reason === 'direct-slow');
}

// ── 6. 驻留期已过时，单轮慢即可切 ──
{
  const prev = { mode: 'direct', since: NOW - 60 * MIN, slowStreak: 0 };
  const d = decideRoute(prev, { directOk: true, directMs: 9000, accelOk: true, accelMs: 1000 }, opts, NOW);
  check('过了驻留期单轮即可切', d.mode === 'accelerate' && d.changed);
}

// ── 7. 加速器自己坏了 → 立刻回直连 ──
{
  const prev = { mode: 'accelerate', since: NOW - 60 * MIN, slowStreak: 0 };
  const d = decideRoute(prev, { directOk: true, directMs: 3000, accelOk: false, accelMs: 0 }, opts, NOW);
  check('加速不可用立刻回直连', d.mode === 'direct' && d.changed && d.reason === 'accel-broken');
}

// ── 8. 加速中但直连够快：要等驻留期才回直连 ──
{
  const fresh = decideRoute({ mode: 'accelerate', since: NOW - 2 * MIN, slowStreak: 0 },
    { directOk: true, directMs: 500, accelOk: true, accelMs: 600 }, opts, NOW);
  check('驻留期内不回直连', fresh.mode === 'accelerate' && !fresh.changed);
  const later = decideRoute({ mode: 'accelerate', since: NOW - 60 * MIN, slowStreak: 0 },
    { directOk: true, directMs: 500, accelOk: true, accelMs: 600 }, opts, NOW);
  check('驻留期后直连够快就回直连', later.mode === 'direct' && later.changed && later.reason === 'direct-good');
}

// ── 9. 直连快但比加速更慢：不切（加速确实有收益） ──
{
  const d = decideRoute({ mode: 'accelerate', since: NOW - 60 * MIN, slowStreak: 0 },
    { directOk: true, directMs: 1400, accelOk: true, accelMs: 400 }, opts, NOW);
  check('直连虽快但加速更快：继续加速', d.mode === 'accelerate' && !d.changed);
}

// ── 10. pin 生命周期 ──
{
  const ttl = opts.pinTtlMin * MIN;
  const pin = { ip: '1.2.3.4', sni: 'real', at: NOW, fails: 0 };
  check('TTL 内可用', pinUsable(pin, NOW + ttl - 1, ttl) === true);
  check('TTL 到期不可用', pinUsable(pin, NOW + ttl, ttl) === false);
  check('时间倒流不可用', pinUsable(pin, NOW - 1, ttl) === false);
  check('空 pin 不可用', pinUsable(null, NOW, ttl) === false);
}

// ── 11. pin 成功：同节点续用不重置起点；换节点重置 ──
{
  const pin = { ip: '1.2.3.4', sni: 'real', at: NOW - 5 * MIN, fails: 1 };
  const same = pinOnSuccess(pin, { ip: '1.2.3.4', sni: 'real' }, NOW);
  check('同节点保持原起点并清零失败', same.at === pin.at && same.fails === 0);
  const other = pinOnSuccess(pin, { ip: '5.6.7.8', sni: 'none' }, NOW);
  check('换节点重开计时且记策略', other.at === NOW && other.ip === '5.6.7.8' && other.sni === 'none');
}

// ── 12. pin 失败：一次容忍，连续两次解钉 ──
{
  const pin = { ip: '1.2.3.4', sni: 'real', at: NOW, fails: 0 };
  const once = pinOnFailure(pin, opts.pinMaxFail);
  check('一次失败只累加不解钉', once && once.fails === 1 && once.ip === pin.ip);
  const twice = pinOnFailure(once, opts.pinMaxFail);
  check('连续两次失败解钉', twice === null);
}

// ── 13. RouteTable 落盘/回读必须无损（否则重启后路由漂移） ──
{
  // 直连 800ms、加速 900ms ⇒ 直连不劣于加速，且已过驻留期，应维持 direct。
  const t = new RouteTable({ 'a.com': { mode: 'direct', since: NOW - 60 * MIN, directMs: 800 } });
  t.apply('a.com', { directOk: true, directMs: 800, accelOk: true, accelMs: 900 }, opts, NOW);
  const raw = JSON.parse(JSON.stringify(t.toJson()));
  const back = RouteTable.fromJson(raw);
  check('路由状态往返一致', back.modeFor('a.com') === 'direct' && back.get('a.com').directMs === 800);
  check('大小写归一', back.modeFor('A.COM') === 'direct');
}

// ── 14. 参数归一：非法值不能变成 NaN 传进判据 ──
{
  const o = normalizeOptions({ adaptiveIntervalMin: 'abc', adaptiveDwellMin: -5, adaptiveImproveRatio: 99 });
  check('非法周期回落默认', o.intervalMin === ADAPTIVE_DEFAULTS.intervalMin);
  check('负驻留期被夹到下限', o.dwellMin === 1);
  check('越界比例被夹到 1', o.improveRatio === 1);
  check('adaptive:false 关闭', normalizeOptions({ adaptive: false }).enabled === false);
}

console.log(`\n${total - failed}/${total} 通过${failed ? `，${failed} 条失败` : ''}`);
process.exit(failed === 0 ? 0 : 1);
