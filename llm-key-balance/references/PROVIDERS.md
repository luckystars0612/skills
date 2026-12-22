# Provider balance endpoints — raw responses

Reference for `scripts/check_balance.mjs`. All requests are `GET` with header
`Authorization: Bearer <key>`. Amounts are returned in the vendor's own currency; never
assume a USD/CNY conversion.

## DeepSeek

`GET https://api.deepseek.com/user/balance` — note: not under `/v1`.

```json
{
  "is_available": true,
  "balance_infos": [
    {"currency": "CNY", "total_balance": "9732.91", "granted_balance": "0.00", "topped_up_balance": "9732.91"},
    {"currency": "USD", "total_balance": "0.00", "granted_balance": "0.00", "topped_up_balance": "0.00"}
  ]
}
```

`is_available` false or every `total_balance` ≤ 0 → key cannot pay for calls. Report each
currency separately (DeepSeek usually returns CNY and a zero USD row).

## OpenRouter

Base: `https://openrouter.ai/api`.

- `GET /v1/key` → `data.label`, `data.limit`, `data.limit_remaining`, `data.usage`,
  `data.usage_daily/weekly/monthly`, `data.is_free_tier`. Works with any API key. `limit` /
  `limit_remaining` are a **per-key cap**, not the account balance; `null` limit means no cap.
- `GET /v1/credits` → `data.total_credits`, `data.total_usage` (USD). Account-wide; needs an
  owner/admin or management key. Returns **403** for ordinary inference keys — report the
  per-key view and say the account balance is unavailable.
- Remaining account balance = `total_credits - total_usage`.

## Moonshot / Kimi

`GET https://api.moonshot.ai/v1/users/me/balance` (international) or
`https://api.moonshot.cn/v1/users/me/balance` (China).

```json
{
  "code": 0,
  "data": {"available_balance": 49.58894, "voucher_balance": 46.58893, "cash_balance": 3.00001},
  "scode": "0x0",
  "status": true
}
```

`available_balance` is total usable balance (voucher + cash). Response has no currency code;
`.cn` bills in CNY, `.ai` is the international platform. A key issued on one host can return
401 on the other; the script tries both `.ai` then `.cn` when no base URL is given.

## SiliconFlow

`GET https://api.siliconflow.com/v1/user/info` (international) or
`https://api.siliconflow.cn/v1/user/info` (China).

```json
{
  "code": 20000,
  "message": "OK",
  "status": true,
  "data": {"balance": "0.88", "chargeBalance": "88.00", "totalBalance": "88.88", "status": "normal"}
}
```

`totalBalance` = usable total. `status` other than `normal` (e.g. suspended) means the key
should not be treated as usable even with a positive balance. No currency field; `.cn` bills
in CNY.

## OpenAI-compatible gateways (New API, One API, relays)

Given `--base-url` (e.g. `https://relay.example.com` or `.../v1`), the script tries in order:

1. `GET {base}/v1/dashboard/billing/credit_grants` → legacy credit summary:
   `total_granted`, `total_used`, `total_available` (USD). Use `total_available` directly
   when present.
2. `GET {base}/v1/dashboard/billing/subscription` → `hard_limit_usd` (fallback
   `soft_limit_usd`, `system_hard_limit_usd`), `has_payment_method`, `access_until`.
   Then `GET {base}/v1/dashboard/billing/usage?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD`
   → `total_usage` in **US cents**. Remaining = `hard_limit_usd - total_usage / 100`.
   - Relays differ in whether `hard_limit_usd` is a lifetime quota (pair with all-time
     usage) or "balance + this month's spend" (pair with current-month usage). The script
     sends the UTC calendar-month window by default. If the computed remaining is negative or
     exceeds `hard_limit_usd`, report the raw `hard_limit_usd` / `total_usage` values and
     say the relay's semantics need checking on its dashboard.
   - Each path is also tried without the `/v1` prefix because some relays mount it at root.
3. Validity-only fallback: `GET {base}/v1/models` (or `{base}/models`) returning 200 means
   the key works, but the relay exposes no standard balance API → report key valid, balance
   unknown. Never fabricate a balance.

Relay example with $12.34 left and $7.66 spent this month:
`hard_limit_usd: 20`, `total_usage: 766` → `20 - 7.66 = 12.34 USD`.
