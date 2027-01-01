/* Hermes SecOps Console — 渲染逻辑
   数据加载：优先 fetch data/sample-data.json（http.server 场景），
   file:// 下 fetch 会被 CORS 拦截 → 降级用 data.js 注入的 window.HERMES_DASHBOARD_DATA。
   路由：hash（#overview / #intent / #hunt / #pipeline），可直接深链截图。 */

"use strict";

const INTENT_ORDER = ["recon", "brute", "exploit", "botnet", "abuse"];
const INTENT_CN = { recon: "侦察", brute: "爆破", exploit: "定向", botnet: "僵尸", abuse: "爬虫" };
const INTENT_COLOR = { recon: "#35e0d0", brute: "#f5b83d", exploit: "#f4566a", botnet: "#9d7bff", abuse: "#7c8db0" };
const STATUS_CN = {
  active: "生效中", aged_candidate: "老化候选", duplicate: "重复", whitelisted_suspect: "疑似误封",
};
const SEV_CN = { blocked: "已封禁", review: "待复核", info: "观察" };
const CATEGORY_CN = {
  icmp_tunnel: "ICMP 隧道", dns_tunnel: "DNS 隧道", c2_beacon: "C2 心跳",
  dga: "DGA 域名", exfil: "异常外联", scan: "扫描外联",
};
const MODE_CN = {
  sync: "全量同步", daily: "每日增量", ips: "IPS 签名", analyze: "一键分析",
  cleanup: "自动维护", hunt: "威胁狩猎",
};

let DATA = null;

/* ── 工具 ─────────────────────────────── */
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
function fmtTime(isoStr) {
  const d = new Date(isoStr);
  if (isNaN(d)) return isoStr;
  const p = n => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function metricsText(m) {
  if (!m || !Object.keys(m).length) return "—";
  const keyCn = {
    payload_avg: "均载荷", resp_max: "最大响应", cv: "CV", samples: "样本",
    interval_avg_s: "间隔均值", entropy: "熵", vowel_ratio: "元音比",
    up_down_ratio: "上下行比", up_bytes: "上行量", sensitive_ports: "敏感端口",
  };
  return Object.entries(m).map(([k, v]) => `${keyCn[k] || k}=${v}`).join(" · ");
}

/* ── 总览 ─────────────────────────────── */
function renderOverview() {
  const root = document.getElementById("view-overview");
  const b = DATA.bans, s = b.summary;
  const findings = DATA.hunt_findings;
  const blocked = findings.filter(f => f.severity === "blocked").length;
  const review = findings.filter(f => f.severity === "review").length;

  // 意图分布（横向堆叠条）
  const dist = {};
  INTENT_ORDER.forEach(k => dist[k] = 0);
  b.entries.forEach(e => dist[e.intent] = (dist[e.intent] || 0) + 1);
  const total = b.entries.length || 1;
  const distBar = INTENT_ORDER.map(k =>
    `<div style="width:${(dist[k] / total * 100).toFixed(1)}%;background:${INTENT_COLOR[k]}" title="${INTENT_CN[k]} ${dist[k]}"></div>`
  ).join("");
  const distLegend = INTENT_ORDER.map(k =>
    `<span><span class="dot" style="background:${INTENT_COLOR[k]}"></span>${INTENT_CN[k]} ${dist[k]}</span>`
  ).join("");

  // 国家分布 Top
  const byCountry = {};
  b.entries.forEach(e => byCountry[e.country] = (byCountry[e.country] || 0) + 1);
  const topCountries = Object.entries(byCountry).sort((a, b2) => b2[1] - a[1]).slice(0, 6);

  // 近期运行
  const runsHtml = DATA.runs.slice(0, 7).map(r => `
    <div class="run-item">
      <span class="run-time">${fmtTime(r.started_at)}</span>
      <div class="run-main">
        <div class="run-title"><span class="skill">${esc(r.skill)}</span> · ${esc(MODE_CN[r.mode] || r.mode)}
          <span class="badge run-${r.status}" style="margin-left:6px">${r.status}</span></div>
        <div class="run-sum">${esc(r.summary)} · ${r.duration_s}s</div>
      </div>
    </div>`).join("");

  // 封禁表（前 10 条）
  const banRows = b.entries.slice(0, 10).map(e => `
    <tr>
      <td class="mono">${esc(e.ip)}${e.kind === "subnet" ? ' <span class="tag">/24</span>' : ""}</td>
      <td><span class="badge ${e.intent}">${INTENT_CN[e.intent]}</span></td>
      <td><span class="badge st-${e.status}">${STATUS_CN[e.status] || e.status}</span></td>
      <td class="mono">${esc(e.source)}</td>
      <td>${esc(e.country)} / ${esc(e.asn)}</td>
      <td class="mono">${fmtTime(e.banned_at)}</td>
    </tr>`).join("");

  root.innerHTML = `
    <div class="grid cols-4">
      <div class="panel kpi"><div class="kpi-value cyan">${s.total_ips}<span style="font-size:15px;color:var(--text-dim)"> +${s.total_subnets}段</span></div>
        <div class="kpi-label">PERMA-BAN 在拦</div><div class="kpi-delta">本周新增 <span class="up">+${s.new_this_week}</span> ↑</div></div>
      <div class="panel kpi"><div class="kpi-value amber">${findings.length}</div>
        <div class="kpi-label">狩猎发现</div><div class="kpi-delta">已封 <span class="up">${blocked}</span> · 待复核 ${review}</div></div>
      <div class="panel kpi"><div class="kpi-value green">${s.total_ips - s.aged_candidates}</div>
        <div class="kpi-label">稳定封禁</div><div class="kpi-delta">老化候选 ${s.aged_candidates} 条待清理</div></div>
      <div class="panel kpi"><div class="kpi-value red">${s.bulletproof}</div>
        <div class="kpi-label">Bulletproof 托管</div><div class="kpi-delta">住宅疑似误封 ${s.residential_suspects}</div></div>
    </div>

    <div class="grid cols-2" style="margin-top:14px">
      <div class="panel">
        <h2>封禁意图分布</h2>
        <div class="dist-bar">${distBar}</div>
        <div class="legend">${distLegend}</div>
        <h2 style="margin-top:18px">来源 Top 国家</h2>
        <table><tbody>${topCountries.map(([c, n]) =>
          `<tr><td class="mono">${esc(c)}</td><td class="mono">${n}</td></tr>`).join("")}</tbody></table>
      </div>
      <div class="panel">
        <h2>近期运行</h2>
        ${runsHtml}
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <h2>PERMA-BAN 列表（前 10 / 共 ${b.entries.length}）</h2>
      <table>
        <thead><tr><th>IP / 子网</th><th>意图</th><th>状态</th><th>来源</th><th>归属</th><th>封禁时间</th></tr></thead>
        <tbody>${banRows}</tbody>
      </table>
    </div>`;
}

/* ── 意图分析：SVG 堆叠柱状时间线 ─────── */
function renderIntentChart() {
  const pts = DATA.intent_timeline.points;
  const W = 860, H = 260, PAD_L = 34, PAD_B = 26, PAD_T = 12;
  const iw = W - PAD_L - 8, ih = H - PAD_B - PAD_T;
  const maxTotal = Math.max(...pts.map(p => INTENT_ORDER.reduce((a, k) => a + p[k], 0)), 1);
  const bw = iw / pts.length;
  let bars = "";
  pts.forEach((p, i) => {
    let y = PAD_T + ih;
    const x = PAD_L + i * bw + bw * 0.15;
    const w = bw * 0.7;
    INTENT_ORDER.forEach(k => {
      const h = p[k] / maxTotal * ih;
      y -= h;
      if (h > 0) bars += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" fill="${INTENT_COLOR[k]}" opacity="0.85"><title>${p.date} ${INTENT_CN[k]}: ${p[k]}</title></rect>`;
    });
    if (i % 2 === 0 || i === pts.length - 1) {
      bars += `<text x="${(x + w / 2).toFixed(1)}" y="${H - 8}" font-size="9" fill="#7c8db0" text-anchor="middle" font-family="monospace">${p.date.slice(5)}</text>`;
    }
  });
  // y 轴刻度
  let ticks = "";
  for (let t = 0; t <= maxTotal; t += Math.ceil(maxTotal / 4)) {
    const y = PAD_T + ih - (t / maxTotal) * ih;
    ticks += `<line x1="${PAD_L}" y1="${y.toFixed(1)}" x2="${W - 8}" y2="${y.toFixed(1)}" stroke="#1d2a44" stroke-width="1"/>
      <text x="${PAD_L - 6}" y="${(y + 3).toFixed(1)}" font-size="9" fill="#7c8db0" text-anchor="end" font-family="monospace">${t}</text>`;
  }
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="意图时间线">${ticks}${bars}</svg>`;
}

function renderIntent() {
  const root = document.getElementById("view-intent");
  const it = DATA.intent_timeline;
  const legend = INTENT_ORDER.map(k =>
    `<span><span class="dot" style="background:${INTENT_COLOR[k]}"></span>${INTENT_CN[k]}</span>`).join("");

  const profileRows = it.profiles.map(p => {
    const high = p.confidence >= 0.75;
    return `<tr>
      <td class="mono">${esc(p.ip)}</td>
      <td><span class="badge ${p.intent}">${esc(p.intent_label)}</span></td>
      <td><div class="conf-bar"><div class="conf-track"><div class="conf-fill${high ? " high" : ""}" style="width:${(p.confidence * 100).toFixed(0)}%"></div></div><span class="conf-num">${(p.confidence * 100).toFixed(0)}%</span></div></td>
      <td>${p.features.map(f => `<span class="tag">${esc(f)}</span>`).join("")}</td>
      <td style="font-size:11.5px;color:var(--text-dim)">${esc(p.action)}</td>
      <td class="mono">${esc(p.trend)}</td>
    </tr>`;
  }).join("");

  // 分布摘要
  const last = it.points[it.points.length - 1], prev = it.points[it.points.length - 2] || last;
  const summary = INTENT_ORDER.map(k => {
    const d = last[k] - prev[k];
    return `<span style="margin-right:14px"><span class="dot" style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${INTENT_COLOR[k]};margin-right:5px"></span>${INTENT_CN[k]} <b class="mono">${last[k]}</b> ${d > 0 ? `<span style="color:var(--red)">▲${d}</span>` : d < 0 ? `<span style="color:var(--green)">▼${-d}</span>` : ""}</span>`;
  }).join("");

  root.innerHTML = `
    <div class="panel">
      <h2>意图分布时间线（窗口 ${it.window_days} 天）</h2>
      <div class="chart-wrap">${renderIntentChart()}</div>
      <div class="legend">${legend}</div>
      <p style="margin-top:10px;font-size:12px;color:var(--text-dim)">今日分布：${summary}</p>
    </div>
    <div class="panel" style="margin-top:14px">
      <h2>攻击者画像 Top ${it.profiles.length}</h2>
      <table>
        <thead><tr><th>IP</th><th>意图</th><th>置信度</th><th>证据特征</th><th>处置建议</th><th>趋势</th></tr></thead>
        <tbody>${profileRows}</tbody>
      </table>
      <p class="empty-note" style="margin-top:8px">意图 5 类与 intent_lib.py intent_categories 对齐：侦察 / 爆破 / 定向 / 僵尸 / 爬虫。定向 0→1 为升级信号。</p>
    </div>`;
}

/* ── 狩猎发现 ─────────────────────────── */
let huntFilter = "all";

function renderHunt() {
  const root = document.getElementById("view-hunt");
  const cats = ["all", ...Object.keys(CATEGORY_CN)];
  const filterBtns = cats.map(c => {
    const n = c === "all" ? DATA.hunt_findings.length : DATA.hunt_findings.filter(f => f.category === c).length;
    const label = c === "all" ? "全部" : CATEGORY_CN[c];
    return `<button data-cat="${c}" class="${huntFilter === c ? "active" : ""}">${label} (${n})</button>`;
  }).join("");

  const list = DATA.hunt_findings.filter(f => huntFilter === "all" || f.category === huntFilter);
  const rows = list.map(f => `<tr>
    <td class="mono">${esc(f.id)}</td>
    <td><span class="badge ${f.severity === "blocked" ? "sev-blocked" : f.severity === "review" ? "sev-review" : "sev-info"}">${SEV_CN[f.severity]}</span></td>
    <td>${esc(f.category_label || CATEGORY_CN[f.category])}</td>
    <td class="mono" style="color:${f.score >= 100 ? "var(--red)" : f.score >= 60 ? "var(--amber)" : "var(--text-dim)"}">${f.score}</td>
    <td class="mono">${esc(f.src)} → ${esc(f.dst)}</td>
    <td class="mono">${esc(f.host)}</td>
    <td>${f.evidence.map(t => `<span class="tag">${esc(t)}</span>`).join("")}</td>
    <td style="font-size:11px;color:var(--text-dim)">${esc(metricsText(f.metrics))}</td>
    <td class="mono">${fmtTime(f.detected_at)}</td>
  </tr>`).join("");

  root.innerHTML = `
    <div class="panel">
      <h2>狩猎发现分类视图</h2>
      <div class="filter-row" id="hunt-filters">${filterBtns}</div>
      <table>
        <thead><tr><th>ID</th><th>严重度</th><th>类别</th><th>评分</th><th>源 → 目标</th><th>主机</th><th>证据</th><th>指标</th><th>发现时间</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="9" class="empty-note">该类别暂无发现</td></tr>'}</tbody>
      </table>
      <p class="empty-note" style="margin-top:8px">评分口径与 linux-threat-hunter 一致：≥100 自动封禁（OUTPUT+FORWARD 双链，24h）· 60–99 人工复核 · 证据标签 TUNNEL/EXFIL/C2_KEEPALIVE/SCAN/DGA。全部为合成样例。</p>
    </div>`;

  root.querySelectorAll("#hunt-filters button").forEach(btn => {
    btn.addEventListener("click", () => { huntFilter = btn.dataset.cat; renderHunt(); });
  });
}

/* ── 封禁编排状态机 ───────────────────── */
function renderPipeline() {
  const root = document.getElementById("view-pipeline");
  const stages = DATA.pipeline.stages;
  const flow = stages.map((st, i) => `
    <div class="state-node">
      <div class="st-name">${esc(st.label)} <span style="color:var(--text-dim);font-size:10px">${esc(st.state)}</span></div>
      <div class="st-count" style="color:${i === 3 ? "var(--cyan)" : "var(--text)"}">${st.count}</div>
      <div class="st-desc">${esc(st.desc)}</div>
    </div>${i < stages.length - 1 ? '<div class="state-arrow">→</div>' : ""}`).join("");

  const guards = DATA.pipeline.guards.map(g => `<li>${esc(g)}</li>`).join("");

  // 意图 × 状态交叉小表
  const cross = {};
  DATA.bans.entries.forEach(e => {
    cross[e.intent] = cross[e.intent] || { total: 0, active: 0 };
    cross[e.intent].total++;
    if (e.status === "active") cross[e.intent].active++;
  });
  const crossRows = INTENT_ORDER.filter(k => cross[k]).map(k => `
    <tr><td><span class="badge ${k}">${INTENT_CN[k]}</span></td>
    <td class="mono">${cross[k].total}</td><td class="mono">${cross[k].active}</td>
    <td class="mono">${cross[k].total - cross[k].active}</td></tr>`).join("");

  root.innerHTML = `
    <div class="panel">
      <h2>封禁编排流水线（多源 → 研判 → 意图 → 执行 → 观察 → 清理）</h2>
      <div class="state-flow">${flow}</div>
    </div>
    <div class="grid cols-2" style="margin-top:14px">
      <div class="panel">
        <h2>研判铁律（最高优先级）</h2>
        <ul class="guards">${guards}</ul>
      </div>
      <div class="panel">
        <h2>意图 × 封禁状态</h2>
        <table>
          <thead><tr><th>意图</th><th>总数</th><th>生效</th><th>非生效</th></tr></thead>
          <tbody>${crossRows}</tbody>
        </table>
        <p class="empty-note" style="margin-top:8px">状态机为演示形状；真实状态以 iptables PERMA-BAN 链与 cleanup DRY-RUN 输出为准。</p>
      </div>
    </div>`;
}

/* ── 路由与启动 ───────────────────────── */
const VIEWS = { overview: renderOverview, intent: renderIntent, hunt: renderHunt, pipeline: renderPipeline };

function route() {
  const view = (location.hash.replace("#", "") || "overview");
  const name = VIEWS[view] ? view : "overview";
  document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
  document.getElementById(`view-${name}`).classList.add("active");
  document.querySelectorAll("#nav a").forEach(a =>
    a.classList.toggle("active", a.dataset.view === name));
  VIEWS[name]();
}

async function loadData() {
  if (window.HERMES_DASHBOARD_DATA) return window.HERMES_DASHBOARD_DATA;
  try {
    const res = await fetch("data/sample-data.json");
    if (!res.ok) throw new Error(res.status);
    return await res.json();
  } catch (e) {
    document.getElementById("view-root").innerHTML =
      `<div class="panel"><p class="empty-note">无法加载数据：${esc(e.message)}。请先运行 python3 generate_sample_data.py 生成 data/data.js，或经 http.server 访问。</p></div>`;
    throw e;
  }
}

(async function init() {
  try {
    DATA = await loadData();
    document.getElementById("meta-chip").textContent =
      `synthetic · seed ${DATA.meta.seed} · ${DATA.meta.generated_at.slice(0, 16).replace("T", " ")}`;
    window.addEventListener("hashchange", route);
    route();
  } catch (e) { /* 错误已在 loadData 内呈现 */ }
})();