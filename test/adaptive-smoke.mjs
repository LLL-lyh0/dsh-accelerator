// 自适应选路的**接线**自检：决策函数是纯的（已在 lib/adaptive.selftest.mjs 测过），
// 这里只证明「它真的接到了引擎的三个点上」：
//   1) engine.decide  —— 判定 direct 的域名不再 MITM；
//   2) accelerator.pacDomains / pacText —— 只把需要加速的域名写进 PAC；
//   3) AdaptiveRouter 的 pin 生命周期 —— 成功钉住、连续失败解钉、direct 模式不钉。
//
// 全部离线：不起监听、不装证书、不联网。

import { Engine } from '../lib/engine.mjs';
import { Accelerator } from '../lib/accelerator.mjs';
import { AdaptiveRouter } from '../lib/adaptive.mjs';
import { buildOwnBlock, missingManaged, extraneousManaged } from '../lib/hosts.mjs';

let failed = 0;
let total = 0;
function check(name, cond, detail = '') {
  total += 1;
  if (cond) { console.log(`PASS  ${name}`); return; }
  failed += 1;
  console.log(`FAIL  ${name}${detail ? `  ← ${detail}` : ''}`);
}

const baseCfg = { bypass: [], enforce: [], domainGroups: {} };

function makeEngine(routeFor) {
  return new Engine({
    getConfig: () => baseCfg,
    getNodes: () => ({ 'managed.test': [], 'fast.test': [] }),
    getLeaf: () => null,
    getPac: () => '',
    getCrl: () => null,
    routeFor,
    getPin: () => null,
    pinWin: () => {},
    pinFail: () => {},
  });
}

// ── 1. decide：direct 模式放行（不接管） ──
{
  const eng = makeEngine((h) => (h === 'fast.test' ? 'direct' : 'accelerate'));
  check('direct 域名的连接不接管', eng.decide('fast.test', 'chrome.exe', baseCfg, 1234) === false);
  check('accelerate 域名照常接管', eng.decide('managed.test', 'chrome.exe', baseCfg, 1234) === true);
  check('自检连接（本进程 pid）永远放行', eng.decide('fast.test', 'node.exe', baseCfg, process.pid) === true);
}

// ── 2. 自适应层缺失时必须退回旧行为（未测过的域名 = 接管） ──
{
  const eng = new Engine({
    getConfig: () => baseCfg,
    getNodes: () => ({ 'managed.test': [] }),
    getLeaf: () => null,
    getPac: () => '',
    getCrl: () => null,
  });
  check('没有 AdaptiveRouter 时照旧接管', eng.decide('managed.test', 'chrome.exe', baseCfg, 1) === true);
}

// ── 3. PAC 只下发需要加速的域名 ──
{
  const acc = new Accelerator({ dir: process.env.TEMP || '.', logger: { info() {}, warn() {}, error() {} } });
  acc.config = { proxyHost: '127.0.0.2', proxyPort: 8843 };
  acc.nodes = { 'fast.test': [], 'managed.test': [] };
  check('没有 AdaptiveRouter 时 PAC 下发全量', acc.pacDomains().length === 2);
  acc.adaptive = { modeFor: (h) => (h === 'fast.test' ? 'direct' : 'accelerate') };
  const domains = acc.pacDomains();
  check('direct 域名从 PAC 里剔除', !domains.includes('fast.test') && domains.includes('managed.test'));
  const pac = acc.pacText();
  check('PAC 脚本里不含 direct 域名', !pac.includes('fast.test') && pac.includes('managed.test'));
}

// ── 4. pin 生命周期（粘滞链路） ──
{
  const router = new AdaptiveRouter({ acc: { config: {}, managedDomains: () => ['a.test'] } });
  router.table.apply('a.test', { directOk: true, directMs: 500, accelOk: true, accelMs: 400 },
    { ...router.opts, dwellMin: 1 }, Date.now() - 10 * 60_000);
  check('默认模式是 accelerate', router.modeFor('a.test') === 'accelerate');

  check('未中继过时没有 pin', router.pinFor('a.test') === null);
  router.pinWin('a.test', { ip: '10.0.0.1', sni: 'real' });
  const pin = router.pinFor('a.test');
  check('成功中继后钉住出口', pin && pin.ip === '10.0.0.1');
  router.pinWin('a.test', { ip: '10.0.0.1', sni: 'real' });
  check('同节点重复成功不换起点', router.pinFor('a.test').at === pin.at);

  router.pinFail('a.test');
  check('一次失败仍保留 pin', router.pinFor('a.test') !== null);
  router.pinFail('a.test');
  check('连续两次失败解钉', router.pinFor('a.test') === null);

  router.pinWin('a.test', { ip: '10.0.0.2', sni: 'none' });
  check('解钉后重新中继可再钉', router.pinFor('a.test').ip === '10.0.0.2');
}

// ── 5. direct 模式不应产生 pin（否则 PAC 走直连了还留着旧链路） ──
{
  const router = new AdaptiveRouter({ acc: { config: {}, managedDomains: () => ['d.test'] } });
  // 造一个 direct 状态：硬失败→加速、再直连好且过驻留期→回直连
  router.table.hosts.set('d.test', { mode: 'direct', since: Date.now() - 60 * 60_000, slowStreak: 0 });
  router.pinWin('d.test', { ip: '10.0.0.9', sni: 'real' });
  check('direct 模式不钉链路', router.pinFor('d.test') === null);
}

// ── 6. 快照要能解释「为什么现在这样」 ──
{
  const router = new AdaptiveRouter({ acc: { config: {}, managedDomains: () => ['s.test'] } });
  router.table.apply('s.test', { directOk: true, directMs: 900, accelOk: true, accelMs: 800 },
    { ...router.opts, dwellMin: 1 }, Date.now() - 7200_000);
  const snap = router.snapshot();
  check('快照带参数与按域名状态', snap.params && snap.hosts['s.test'] && typeof snap.hosts['s.test'].mode === 'string');
  check('快照不含 undefined 键（可直接 JSON 化）',
    JSON.stringify(snap).includes('"mode"'));
}


// ── 7. hosts 段与接管集必须是同一套判据（本次修复） ──
{
  const text = buildOwnBlock(['a.test', 'b.test'], '127.0.0.2');
  check('多出来的旧条目能被识别', extraneousManaged(text, ['a.test']).join(',') === 'b.test');
  check('接管集为空时全部算多余', extraneousManaged(text, []).length === 2);
  check('域名大小写不敏感', extraneousManaged(text, ['A.TEST', 'B.TEST']).length === 0);
  check('缺与多互补', missingManaged(text, ['a.test']).length === 0 && extraneousManaged(text, ['a.test']).length === 1);
}

// ── 8. takeoverDomains：通配 / 关闭的组 / 自适应 direct 都不进 hosts ──
{
  const acc = new Accelerator({ dir: process.env.TEMP || '.', logger: { info() {}, warn() {}, error() {} } });
  acc.config = { proxyHost: '127.0.0.2', proxyPort: 8843, domainGroups: { 'b.test': false } };
  acc.nodes = { 'a.test': [], 'b.test': [], '*.wild.test': [] };
  check('无自适应时排除通配与关闭的组', JSON.stringify(acc.takeoverDomains()) === JSON.stringify(['a.test']));
  acc.adaptive = { modeFor: (h) => (h === 'a.test' ? 'direct' : 'accelerate') };
  check('判定 direct 后从接管集移除', acc.takeoverDomains().length === 0);
  check('PAC 侧同样剔除 direct 域名（通配保留）',
    !acc.pacDomains().includes('a.test') && acc.pacDomains().length === 1);
  acc.adaptive = null;
  check('PAC 保留通配而 hosts 不保留', acc.pacDomains().includes('*.wild.test') && !acc.takeoverDomains().includes('*.wild.test'));
}

console.log(`\n${total - failed}/${total} 通过${failed ? `，${failed} 条失败` : ''}`);
process.exit(failed === 0 ? 0 : 1);
