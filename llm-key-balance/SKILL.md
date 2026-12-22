---
name: llm-key-balance
title: "LLM API Key Balance Check"
description: >-
  Check the remaining balance, credit or quota of an LLM API key and whether it
  can still pay for calls. Supports DeepSeek (/user/balance), OpenRouter
  (/api/v1/key, /api/v1/credits), Moonshot/Kimi (/v1/users/me/balance),
  SiliconFlow (/v1/user/info) and DeepSeek/OpenAI-compatible relay gateways such
  as New API and One API (/v1/dashboard/billing/*). Use this skill whenever the
  user asks how much money or balance a key has left, or whether a key still
  works: "check số dư key này", "key này còn bao nhiêu tiền", "kiểm tra balance
  key", "check credit DeepSeek", "how much is left on this API key", "is this
  key still valid", "check quota for sk-...". Works with a key pasted in chat,
  in a key file, or in an env var. Not for making model calls with the key,
  rotating or revoking keys, or topping up an account.
tags: [api-key, balance, quota, deepseek, openrouter, moonshot, siliconflow]
---
# LLM API Key Balance Check

Report how much balance an LLM API key has left, using the vendor's own API, without ever
exposing the full key. Reply in the user's language.

`SKILL_DIR` below is the directory holding this file. Substitute its real path.

## Hard rules

1. **Never print, echo or log the full key.** Output only the masked form the script prints
   (e.g. `sk-7cf7…2306`). Do not put the key in a report, file, commit or screenshot. If the
   user pasted it in chat, suggest rotating it on the vendor dashboard afterwards.
2. **Do not fan the key out to unrelated vendors.** Every probe sends the key to that vendor.
   Probe only the detected/target provider; use `--try-all` or another `--provider` only
   when the user says the key belongs to that vendor or explicitly agrees.
3. **Read-only.** Only GET the balance endpoints. Never call model/completion endpoints, spend
   tokens, redeem codes, change settings or try to top up.
4. **Prefer `LLM_API_KEY` env var or `--key-file` over `--key`**, so the key stays out of
   shell history. `--key-file` scans a file for `sk-...` tokens and checks each one.

## Inputs to collect

- The key: pasted in chat, a file path (e.g. `--key-file`), or `LLM_API_KEY` in the env.
- The provider: a name, a base URL, or a key prefix. Ambiguity is normal for generic `sk-`
  keys — see the routing table.

| Signal | Provider |
|---|---|
| key starts with `sk-or-`, or base host is `openrouter.ai` | `openrouter` |
| base host is `api.deepseek.com`, or no provider/base URL given | `deepseek` |
| base host is `api.moonshot.ai` / `api.moonshot.cn` | `moonshot` |
| base host is `api.siliconflow.com` / `api.siliconflow.cn` | `siliconflow` |
| any other `--base-url` (relay, proxy, New API, One API) | `gateway` |

Generic `sk-` + hex keys are usually DeepSeek, but Moonshot, SiliconFlow and New API relays use
the same shape. Start with DeepSeek unless the user says otherwise.

## Procedure

1. **Resolve key and provider** from the inputs above. If the user gave a base URL, pass it
   as `--base-url`; known hosts auto-route to their vendor, unknown hosts use the gateway
   billing probe.
2. **Run the script** (sample responses and endpoint details: `references/PROVIDERS.md`):

   ```bash
   LLM_API_KEY='<key>' node "$SKILL_DIR/scripts/check_balance.mjs" --provider deepseek
   node "$SKILL_DIR/scripts/check_balance.mjs" --key-file /path/to/keys.txt --provider deepseek --json
   node "$SKILL_DIR/scripts/check_balance.mjs" --provider gateway --base-url https://relay.example.com/v1 --key-file /path/to/key.txt
   ```

   `--provider auto` (default) picks the provider from `--base-url` / key prefix; `--json`
   prints the normalized result object.
3. **If the key is a generic `sk-` key and DeepSeek returns 401**, do not silently spray other
   vendors. Ask which vendor or relay the key came from, then rerun with `--provider` or
   `--base-url`. Use `--try-all` only when the user explicitly agrees that probing the listed
   vendors with that key is fine, and say in the reply which vendors received it.
4. **For unknown relays** the script tries `/v1/dashboard/billing/credit_grants`, then
   `subscription` + `usage`, then falls back to `/models` (key validity only). If the relay
   rejects `/v1/dashboard/billing/*` but `/v1/models` answers 200, report "key valid, balance
   unknown" instead of a number.
5. **Check zero balance**: `available` false or remaining ≤ 0 means the key cannot make paid
   calls — say so plainly.
6. **Report** using the output contract below.

## Output contract

In chat, give a compact summary: provider, masked key, remaining balance with currency,
breakdown, usable yes/no, endpoint(s) used, and check time (UTC). For several keys, output a
table: masked key | provider | remaining | usable | note. With `--json`, quote the relevant
fields instead of inventing numbers. Report amounts in the vendor's currency; convert only if
the user asks, and label any conversion rate/date as approximate.

## Provider endpoints

| Provider | Request | Balance fields |
|---|---|---|
| `deepseek` | `GET {base}/user/balance` (root, not under `/v1`) | `is_available`; `balance_infos[].currency`, `total_balance`, `granted_balance`, `topped_up_balance` |
| `openrouter` | `GET https://openrouter.ai/api/v1/key`, then `/api/v1/credits` | key: `label`, `limit`, `limit_remaining`, `usage`, `is_free_tier`; credits (owner/management key only, 403 for inference keys): `total_credits - total_usage` USD |
| `moonshot` | `GET https://api.moonshot.ai/v1/users/me/balance` (CN: `api.moonshot.cn`) | `data.available_balance`, `voucher_balance`, `cash_balance` |
| `siliconflow` | `GET https://api.siliconflow.com/v1/user/info` (CN: `api.siliconflow.cn`) | `data.totalBalance`, `balance`, `chargeBalance`, `status` |
| `gateway` | `GET {base}/v1/dashboard/billing/credit_grants`, else `.../subscription` + `.../usage?start_date=&end_date=` | `total_available`; or `hard_limit_usd - total_usage/100` (usage in US cents, USD) |

## Failure handling

| Symptom | Meaning / action |
|---|---|
| HTTP 401 | Key invalid/revoked, or wrong provider. Confirm the provider/base URL with the user; never spray other vendors automatically |
| HTTP 403 on OpenRouter `/credits` | Normal for inference keys. Report per-key `limit_remaining` and say account credit balance is unavailable |
| 404 on a balance path | Vendor/relay does not expose it. Use `/models` validity fallback and state balance is unknown |
| 429 or 5xx | Rate-limited or temporary. Wait briefly, retry once, then report the status |
| Timeout / network error | Report it; do not retry other vendors with the key |
| `status: no_balance_endpoint` | Key works but vendor has no standard balance API — report "valid, balance unknown" |
| `--try-all` | Only with explicit user consent; mention which vendors were probed |

## Examples

Input: `check key này còn bao nhiêu tiền sk-7cf78de0174641d49b48ce9f48bc2306`

Output:
```
Key         : sk-7cf7…2306
Provider    : deepseek
Result      : OK — balance resolved
Usable      : yes
Balance     : 9,732.91 CNY [total_balance] (total 9,732.91; topped-up 9,732.91; granted 0.00)
Endpoint(s) : https://api.deepseek.com/user/balance
Checked     : 2026-12-22T05:00:00.000Z
```

Input: `check balance key ở https://relay.example.com/v1` (file `keys.txt`)

Output:
```
Key         : sk-abcd…9f2e
Provider    : gateway
Result      : OK — balance resolved
Usable      : yes
Balance     : 12.34 USD [gateway_billing] (total 20; used 7.66)
Endpoint(s) : https://relay.example.com/v1/dashboard/billing/subscription , https://relay.example.com/v1/dashboard/billing/usage?...
```

## Windows (win32) platform notes

The script is cross-platform Node.js (18+). In PowerShell set the key in the environment
instead of an inline POSIX prefix:

```powershell
$env:LLM_API_KEY = 'sk-...'
node "$SKILL_DIR\scripts\check_balance.mjs" --provider deepseek
node "$SKILL_DIR\scripts\check_balance.mjs" --key-file .\keys.txt --provider deepseek --json
```

Replace `SKILL_DIR` with the skill directory path, e.g.
`$env:USERPROFILE\.minimax\skills\llm-key-balance`.
