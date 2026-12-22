#!/usr/bin/env node
// check_balance.mjs — check the remaining balance/credit of an LLM API key.
// Providers: deepseek, openrouter, moonshot, siliconflow, gateway (New API / One API /
// OpenAI-compatible relay with billing endpoints). Zero dependencies; Node 18+.
// Safety: the full key is never printed or written anywhere — only a masked form.

import { readFileSync } from 'node:fs';

const HELP = `Usage:
  node check_balance.mjs --provider deepseek --key-file FILE [--json]
  LLM_API_KEY=sk-... node check_balance.mjs --provider deepseek
  node check_balance.mjs --provider gateway --base-url https://relay.example.com/v1 --key-file FILE
  node check_balance.mjs --base-url https://api.deepseek.com --key-file FILE

Options:
  --provider <name>   deepseek | openrouter | moonshot | siliconflow | gateway | auto (default: auto)
  --base-url <url>    API root or /v1 base URL. Selecting a base URL implies a provider
                      (known hosts map to their vendor, anything else uses gateway billing).
  --key <key>         Key value. Prefer LLM_API_KEY or --key-file so the key stays out of history.
  --key-file <path>   File to scan for sk-... tokens (one or more keys; duplicates removed).
  --try-all           Try every known vendor until one resolves. LEAKS THE KEY to each vendor
                      probed — only use when the user explicitly agrees.
  --timeout-ms <n>    Per-request timeout (default 15000).
  --json              Machine-readable output.
  -h, --help          Show this help.

Environment:
  LLM_API_KEY         Key value when --key / --key-file are not given.

Exit codes: 0 = balance/key status resolved, 1 = unresolved/invalid, 2 = usage error.`;

function barf(msg) {
  console.error('error: ' + msg);
  process.exit(2);
}

function parseArgs(argv) {
  const o = {
    provider: 'auto', baseUrl: null, key: null, keyFile: null,
    json: false, tryAll: false, timeoutMs: 15000, help: false,
  };
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) barf('missing value for ' + a);
      return argv[++i];
    };
    if (a === '--provider') o.provider = next().toLowerCase();
    else if (a === '--base-url') o.baseUrl = next();
    else if (a === '--key') o.key = next();
    else if (a === '--key-file') o.keyFile = next();
    else if (a === '--timeout-ms') {
      const n = Number(next());
      if (!Number.isFinite(n) || n <= 0) barf('--timeout-ms must be a positive number');
      o.timeoutMs = n;
    }
    else if (a === '--try-all') o.tryAll = true;
    else if (a === '--json') o.json = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '--key-stdin') o.key = readFileSync(0, 'utf8').trim();
    else if (a.startsWith('-')) barf('unknown option ' + a);
    else pos.push(a);
  }
  if (!o.key && pos.length === 1) o.key = pos[0];
  else if (pos.length > 1) barf('unexpected arguments: ' + pos.join(' '));
  return o;
}

const KNOWN_PROVIDERS = ['deepseek', 'openrouter', 'moonshot', 'siliconflow', 'gateway'];

function maskKey(key) {
  if (!key) return '(none)';
  if (key.length <= 12) return key.slice(0, 2) + '…' + key.slice(-2);
  return key.slice(0, 7) + '…' + key.slice(-4);
}

function redact(str, key) {
  if (str == null) return str;
  let s = String(str);
  if (key) s = s.split(key).join(maskKey(key));
  return s;
}

function num(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function round6(n) {
  return n == null ? null : Math.round(n * 1e6) / 1e6;
}

function stripV1(u) {
  let s = String(u || '').trim().replace(/\/+$/, '');
  if (/\/v1$/i.test(s)) s = s.replace(/\/v1$/i, '');
  return s;
}

function hostOf(u) {
  try { return new URL(u).hostname.toLowerCase(); } catch { return ''; }
}

function pad2(n) { return String(n).padStart(2, '0'); }
function ymd(d) { return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate()); }

async function httpJson(url, key, timeoutMs) {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let body = null;
    try { body = JSON.parse(text); } catch { /* non-JSON body */ }
    return { status: res.status, ok: res.ok, body, snippet: text.slice(0, 200) };
  } catch (err) {
    const name = err && err.name;
    const msg = name === 'TimeoutError' ? 'request timed out after ' + timeoutMs + 'ms' : String((err && err.message) || err);
    return { status: 0, ok: false, error: msg };
  }
}

function result(provider, key, fields) {
  return {
    provider,
    key: maskKey(key),
    status: fields.status || 'ok',
    available: fields.available ?? null,
    balance_known: fields.balance_known ?? (fields.balances && fields.balances.length > 0),
    balances: fields.balances || [],
    details: fields.details || {},
    endpoints: fields.endpoints || [],
    notes: fields.notes || [],
    checked_at: new Date().toISOString(),
  };
}

function invalidKey(provider, key, endpoints, r) {
  return result(provider, key, {
    status: 'invalid_key',
    available: false,
    notes: ['HTTP 401 from ' + endpoints[endpoints.length - 1] + ' — key is invalid/revoked for this provider'],
    endpoints,
    details: { http_status: r ? r.status : 401 },
  });
}

function httpFailure(provider, key, endpoints, r, extraNotes) {
  const notes = [];
  if (r && r.status === 0) notes.push('network error: ' + r.error);
  else if (r) notes.push('HTTP ' + r.status + (r.snippet ? ' — ' + r.snippet.replace(/\s+/g, ' ').slice(0, 140) : ''));
  return result(provider, key, {
    status: 'error',
    available: null,
    endpoints,
    notes: notes.concat(extraNotes || []),
    details: { http_status: r ? r.status : null },
  });
}

async function checkDeepseek(root, key, t) {
  const base = stripV1(root || 'https://api.deepseek.com');
  const url = base + '/user/balance';
  const r = await httpJson(url, key, t);
  if (r.status === 401) return invalidKey('deepseek', key, [url], r);
  if (r.status === 200 && r.body && Array.isArray(r.body.balance_infos)) {
    const balances = r.body.balance_infos.map((b) => ({
      currency: b.currency ?? null,
      kind: 'total_balance',
      remaining: num(b.total_balance),
      total: num(b.total_balance),
      granted: num(b.granted_balance),
      topped_up: num(b.topped_up_balance),
    }));
    const declared = typeof r.body.is_available === 'boolean' ? r.body.is_available : null;
    const positive = balances.some((b) => b.remaining != null && b.remaining > 0);
    const notes = [];
    if (declared === true && !positive) notes.push('is_available=true but every currency shows total_balance <= 0');
    return result('deepseek', key, {
      available: declared ?? (balances.length ? positive : null),
      balances,
      details: { is_available: declared },
      endpoints: [url],
      notes,
    });
  }
  return httpFailure('deepseek', key, [url], r);
}

async function checkOpenrouter(root, key, t) {
  const base = stripV1(root || 'https://openrouter.ai/api');
  const keyUrl = base + '/v1/key';
  const creditsUrl = base + '/v1/credits';
  const kr = await httpJson(keyUrl, key, t);
  if (kr.status === 401) return invalidKey('openrouter', key, [keyUrl], kr);
  if (!(kr.status === 200 && kr.body && (kr.body.data || kr.body.limit !== undefined))) {
    return httpFailure('openrouter', key, [keyUrl], kr);
  }
  const d = kr.body.data || kr.body;
  const details = {
    label: d.label ?? null,
    limit: num(d.limit),
    limit_remaining: num(d.limit_remaining),
    usage: num(d.usage),
    usage_daily: num(d.usage_daily),
    usage_weekly: num(d.usage_weekly),
    usage_monthly: num(d.usage_monthly),
    is_free_tier: d.is_free_tier ?? null,
  };
  const notes = [];
  const endpoints = [keyUrl];
  const balances = [];
  let available = null;

  const cr = await httpJson(creditsUrl, key, t);
  if (cr.status === 200 && cr.body && (cr.body.data || cr.body.total_credits !== undefined)) {
    const c = cr.body.data || cr.body;
    const total = num(c.total_credits);
    const used = num(c.total_usage);
    if (total != null && used != null) {
      balances.push({ currency: 'USD', kind: 'account_credits', remaining: round6(total - used), total, usage: used });
      endpoints.push(creditsUrl);
    }
  } else if (cr.status === 403) {
    notes.push('GET ' + creditsUrl + ' requires a management/owner key (403 for inference keys); account credit balance unavailable, per-key view only');
  }

  if (details.limit_remaining != null) {
    balances.push({ currency: 'USD', kind: 'key_limit_remaining', remaining: details.limit_remaining, limit: details.limit, usage: details.usage });
    available = details.limit_remaining > 0;
  }
  if (available == null) {
    const acct = balances.find((b) => b.kind === 'account_credits');
    available = acct ? acct.remaining > 0 : null;
  }
  return result('openrouter', key, { available, balances, details, endpoints, notes });
}

async function checkMoonshot(root, key, t) {
  const bases = root ? [stripV1(root)] : ['https://api.moonshot.ai', 'https://api.moonshot.cn'];
  const endpoints = [];
  let last = null;
  for (const base of bases) {
    const url = base + '/v1/users/me/balance';
    endpoints.push(url);
    const r = await httpJson(url, key, t);
    last = r;
    if (r.status === 200 && r.body && r.body.data && typeof r.body.data === 'object') {
      const d = r.body.data;
      const available = num(d.available_balance);
      return result('moonshot', key, {
        available: available == null ? null : available > 0,
        balances: [{
          currency: base.endsWith('.cn') ? 'CNY' : null,
          kind: 'available_balance',
          remaining: available,
          voucher: num(d.voucher_balance),
          cash: num(d.cash_balance),
        }],
        details: { code: r.body.code ?? null, status: r.body.status ?? null },
        endpoints: [url],
        notes: base.endsWith('.cn') ? [] : ['Moonshot balance response has no currency field; the .cn host bills in CNY, the .ai host is the international platform'],
      });
    }
    if (r.status !== 401 && r.status !== 404 && r.status !== 0) break;
  }
  if (last && last.status === 401) return invalidKey('moonshot', key, endpoints, last);
  return httpFailure('moonshot', key, endpoints, last);
}

async function checkSiliconflow(root, key, t) {
  const bases = root ? [stripV1(root)] : ['https://api.siliconflow.com', 'https://api.siliconflow.cn'];
  const endpoints = [];
  let last = null;
  for (const base of bases) {
    const url = base + '/v1/user/info';
    endpoints.push(url);
    const r = await httpJson(url, key, t);
    last = r;
    if (r.status === 200 && r.body && r.body.data && typeof r.body.data === 'object') {
      const d = r.body.data;
      const total = num(d.totalBalance);
      const bal = num(d.balance);
      const charge = num(d.chargeBalance);
      const remaining = total ?? bal;
      const st = String(d.status ?? '').toLowerCase();
      return result('siliconflow', key, {
        available: remaining == null ? null : (remaining > 0 && (st === '' || st === 'normal')),
        balances: [{ currency: base.endsWith('.cn') ? 'CNY' : null, kind: 'totalBalance', remaining, total, balance: bal, charge }],
        details: { account_status: d.status ?? null },
        endpoints: [url],
        notes: base.endsWith('.cn') ? [] : ['SiliconFlow response has no currency field; the .cn host bills in CNY'],
      });
    }
    if (r.status !== 401 && r.status !== 404 && r.status !== 0) break;
  }
  if (last && last.status === 401) return invalidKey('siliconflow', key, endpoints, last);
  return httpFailure('siliconflow', key, endpoints, last);
}

async function checkGateway(root, key, t) {
  if (!root) return result('gateway', key, { status: 'error', available: null, notes: ['gateway provider needs --base-url'] });
  const base = stripV1(root);
  const now = new Date();
  const monthStart = ymd(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)));
  const today = ymd(now);
  const endpoints = [];
  const notes = [];

  // 1) Legacy OpenAI credit_grants — direct remaining when the relay implements it.
  for (const prefix of ['/v1', '']) {
    const url = base + prefix + '/dashboard/billing/credit_grants';
    endpoints.push(url);
    const r = await httpJson(url, key, t);
    if (r.status === 401) return invalidKey('gateway', key, endpoints, r);
    if (r.status === 200 && r.body && r.body.total_available !== undefined) {
      return result('gateway', key, {
        available: num(r.body.total_available) != null ? num(r.body.total_available) > 0 : null,
        balances: [{
          currency: 'USD', kind: 'credit_grants',
          remaining: num(r.body.total_available), total: num(r.body.total_granted), usage: num(r.body.total_used),
        }],
        endpoints: [url],
      });
    }
  }

  // 2) Subscription + usage (New API / One API read these for OpenAI/Custom channels).
  let sub = null, subUrl = null;
  for (const prefix of ['/v1', '']) {
    const url = base + prefix + '/dashboard/billing/subscription';
    endpoints.push(url);
    const r = await httpJson(url, key, t);
    if (r.status === 401) return invalidKey('gateway', key, endpoints, r);
    if (r.status === 200 && r.body) { sub = r.body; subUrl = url; break; }
  }
  if (sub) {
    const hard = num(sub.hard_limit_usd) ?? num(sub.soft_limit_usd) ?? num(sub.system_hard_limit_usd);
    let usage = null, usageUrl = null;
    for (const prefix of ['/v1', '']) {
      const url = base + prefix + '/dashboard/billing/usage?start_date=' + monthStart + '&end_date=' + today;
      endpoints.push(url);
      const r = await httpJson(url, key, t);
      if (r.status === 401) return invalidKey('gateway', key, endpoints, r);
      if (r.status === 200 && r.body && r.body.total_usage !== undefined) { usage = num(r.body.total_usage); usageUrl = url; break; }
    }
    if (hard != null && usage != null) {
      const usedUsd = usage / 100; // billing usage is reported in US cents
      return result('gateway', key, {
        available: round6(hard - usedUsd) > 0,
        balances: [{
          currency: 'USD', kind: 'gateway_billing',
          remaining: round6(hard - usedUsd), total: hard, usage: round6(usedUsd),
        }],
        details: { hard_limit_usd: hard, total_usage_cents: usage, period_utc: [monthStart, today], subscription_url: subUrl, usage_url: usageUrl },
        endpoints: [subUrl, usageUrl],
        notes: ['remaining = hard_limit_usd - total_usage/100 (usage reported in US cents); some relays cap usage to the UTC calendar month, verify against the relay dashboard if numbers look off'],
      });
    }
    notes.push('gateway billing endpoints answered but hard_limit_usd or total_usage was missing');
  }

  // 3) Validity-only fallback: /models answers 200 → key works, balance unknown.
  for (const prefix of ['/v1', '']) {
    const url = base + prefix + '/models';
    endpoints.push(url);
    const r = await httpJson(url, key, t);
    if (r.status === 401) return invalidKey('gateway', key, endpoints, r);
    if (r.status === 200) {
      notes.push('key is valid (' + url + ' answered 200) but the relay exposes no standard balance endpoint; balance unknown');
      return result('gateway', key, { status: 'no_balance_endpoint', available: true, balance_known: false, endpoints, notes });
    }
  }
  return result('gateway', key, {
    status: 'error', available: null, endpoints,
    notes: notes.concat(['no billing or /models endpoint answered 200 — check --base-url and whether the relay follows the OpenAI-compatible layout']),
  });
}

const CHECKERS = {
  deepseek: checkDeepseek,
  openrouter: checkOpenrouter,
  moonshot: checkMoonshot,
  siliconflow: checkSiliconflow,
  gateway: checkGateway,
};

function providerForBase(baseUrl) {
  const h = hostOf(baseUrl);
  if (!h) return null;
  if (h === 'api.deepseek.com' || h.endsWith('.deepseek.com')) return 'deepseek';
  if (h === 'openrouter.ai' || h.endsWith('.openrouter.ai')) return 'openrouter';
  if (h === 'api.moonshot.ai' || h === 'api.moonshot.cn' || h.endsWith('.moonshot.ai') || h.endsWith('.moonshot.cn')) return 'moonshot';
  if (h.endsWith('.siliconflow.com') || h.endsWith('.siliconflow.cn')) return 'siliconflow';
  return 'gateway';
}

async function runOne(key, opts) {
  let provider = opts.provider;
  if (provider === 'auto') {
    if (opts.baseUrl) provider = providerForBase(opts.baseUrl);
    else if (/^sk-or-/.test(key)) provider = 'openrouter';
    else provider = 'deepseek';
  }
  if (!CHECKERS[provider]) barf('unknown provider "' + provider + '" (expected: auto|' + KNOWN_PROVIDERS.join('|') + ')');

  if (opts.tryAll && !opts.baseUrl) {
    const order = ['deepseek', 'openrouter', 'moonshot', 'siliconflow'];
    let last = null;
    for (const p of order) {
      const res = await CHECKERS[p](null, key, opts.timeoutMs);
      last = res;
      if (res.status === 'ok' && res.balance_known) {
        res.notes = (res.notes || []).concat(['--try-all probed ' + (order.indexOf(p) + 1) + ' of ' + order.length + ' vendors; the key was sent to each probed vendor']);
        return res;
      }
    }
    return last;
  }
  return CHECKERS[provider](opts.baseUrl, key, opts.timeoutMs);
}

function fmtMoney(v) {
  if (v == null) return 'n/a';
  return Number(v).toLocaleString('en-US', { maximumFractionDigits: 6 });
}

function renderText(res) {
  const lines = [];
  lines.push('Key       : ' + res.key);
  lines.push('Provider  : ' + res.provider);
  if (res.status === 'invalid_key') {
    lines.push('Result    : INVALID — HTTP 401 (wrong provider or revoked key)');
  } else if (res.status === 'ok' && res.balance_known) {
    lines.push('Result    : OK — balance resolved');
    lines.push('Usable    : ' + (res.available === true ? 'yes' : res.available === false ? 'no (zero/empty balance)' : 'unknown'));
    if (res.balances.length) {
      for (const b of res.balances) {
        const parts = [];
        if (b.total != null && b.total !== b.remaining) parts.push('total ' + fmtMoney(b.total));
        if (b.topped_up != null) parts.push('topped-up ' + fmtMoney(b.topped_up));
        if (b.granted != null) parts.push('granted ' + fmtMoney(b.granted));
        if (b.voucher != null) parts.push('voucher ' + fmtMoney(b.voucher));
        if (b.cash != null) parts.push('cash ' + fmtMoney(b.cash));
        if (b.charge != null) parts.push('charge ' + fmtMoney(b.charge));
        if (b.usage != null) parts.push('used ' + fmtMoney(b.usage));
        if (b.limit != null) parts.push('limit ' + fmtMoney(b.limit));
        lines.push('Balance   : ' + fmtMoney(b.remaining) + ' ' + (b.currency || '(currency not returned)') + ' [' + b.kind + ']' + (parts.length ? ' (' + parts.join('; ') + ')' : ''));
      }
    }
  } else if (res.status === 'no_balance_endpoint') {
    lines.push('Result    : KEY VALID, balance unknown — no standard balance endpoint on this vendor');
  } else {
    lines.push('Result    : UNRESOLVED (' + (res.details && res.details.http_status ? 'HTTP ' + res.details.http_status : 'error') + ')');
  }
  if (res.endpoints && res.endpoints.length) lines.push('Endpoint(s): ' + res.endpoints.join(' , '));
  if (res.notes && res.notes.length) for (const n of res.notes) lines.push('Note      : ' + n);
  lines.push('Checked   : ' + res.checked_at);
  return lines.join('\n');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) { console.log(HELP); return; }

  let keys = [];
  if (opts.keyFile) {
    let raw;
    try { raw = readFileSync(opts.keyFile, 'utf8'); }
    catch (e) { barf('cannot read --key-file ' + opts.keyFile + ': ' + e.message); }
    const found = raw.match(/sk-[A-Za-z0-9_-]{12,}/g) || [];
    keys = [...new Set(found)];
    if (!keys.length) barf('no sk-... token found in ' + opts.keyFile);
  } else {
    const k = opts.key || process.env.LLM_API_KEY || '';
    if (!k.trim()) barf('no key given: pass --key-file FILE, --key KEY, or set LLM_API_KEY');
    keys = [k.trim()];
  }

  const results = [];
  for (const key of keys) {
    const res = await runOne(key, opts);
    results.push(res);
  }

  if (opts.json) {
    const out = results.length === 1 ? results[0] : results;
    console.log(JSON.stringify(out, null, 2));
  } else {
    results.forEach((res, idx) => {
      if (idx > 0) console.log('\n' + '-'.repeat(60) + '\n');
      console.log(renderText(res));
    });
  }

  const anyResolved = results.some((r) => r.status === 'ok' || r.status === 'no_balance_endpoint');
  process.exitCode = anyResolved ? 0 : 1;
}

main().catch((err) => {
  console.error('error: ' + (err && err.message ? err.message : String(err)));
  process.exit(1);
});
