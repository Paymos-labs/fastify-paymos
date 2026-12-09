# @paymos/fastify

Official **Fastify 5** plugin for [Paymos](https://paymos.io) — a custodial crypto payment processor for merchants.

- **5 accepted assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed asset (`XAUT`).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI` (11 networks support withdrawals; `NEAR` and `SUI` are deposit-only).
- **Single API base URL:** `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
- **Canonical HMAC-SHA256 request signing:** `X-Request-Timestamp` + `Authorization: HMAC-SHA256 {api_key}:{signature}` with RFC 3986 query canonicalization, RFC 7807 `PaymosApiError` parsing, strict HTTPS anti-SSRF base URL validation, and safe retries.
- **Encapsulated raw-body webhook verification:** `paymosWebhookPlugin` registers `parseAs: 'buffer'` for `application/json` **only inside its encapsulated Fastify scope**, keeping normal JSON parsing untouched on every other route in your application.

## Requirements

- Node.js `>= 20.0.0`
- Fastify `^5.0.0`

## Installation

```bash
npm install @paymos/fastify fastify
```

## Quick Start

```ts
import Fastify from 'fastify';
import paymosFastify from '@paymos/fastify';

const app = Fastify({ logger: true });

await app.register(paymosFastify, {
  apiKey: process.env.PAYMOS_API_KEY,       // pk_test_... (Sandbox) or pk_live_... (Production)
  apiSecret: process.env.PAYMOS_API_SECRET, // sk_test_... or sk_live_...
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET, // whsec_...
  webhook: {
    path: '/webhooks/paymos',
    onEvent: async (event, request, reply) => {
      request.log.info({ eventId: event.event_id, type: event.event_type }, 'Verified Paymos webhook');

      if (event.event_type === 'invoice.paid') {
        // Deduplicate by event.event_id before fulfilling the order
      }

      return { received: true };
    },
  },
});

// Normal JSON routes on the same Fastify instance continue parsing JSON objects automatically
app.post('/checkout', async (request, reply) => {
  const { orderId, amount } = request.body as { orderId: string; amount: string };

  const invoice = await app.paymos!.createInvoice({
    project_id: process.env.PAYMOS_PROJECT_ID!,
    amount,
    currency: 'USD', // Fiat-priced invoices omit `network`; payer selects asset and network on checkout
    external_order_id: orderId,
  });

  return reply.code(201).send({
    invoice_id: invoice.invoice_id,
    payment_url: invoice.payment_url,
  });
});

await app.listen({ port: 3000, host: '0.0.0.0' });
```

## Registering the Encapsulated Webhook Plugin Separately

If you prefer explicit route registration or run a webhook-only service without API keys, register `paymosWebhookPlugin` directly. Because `paymosWebhookPlugin` is intentionally **not** wrapped with `fastify-plugin`, its raw-body `application/json` parser stays strictly isolated to the webhook route:

```ts
import Fastify from 'fastify';
import { paymosWebhookPlugin } from '@paymos/fastify';

const app = Fastify();

await app.register(paymosWebhookPlugin, {
  path: '/webhooks/paymos',
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,
  toleranceSeconds: 300, // Bounded 0..86400
  onEvent: async (event) => {
    switch (event.event_type) {
      case 'invoice.paid':
      case 'invoice.paid_over':
        // Mark order paid
        break;
      case 'withdrawal.completed':
        // Reconcile payout or refund completion
        break;
    }
  },
});
```

### Webhook Security Guarantees

- Verifies `X-Webhook-Signature: t={unix},v1={hex}` over `{t}.{raw_body}` using `crypto.timingSafeEqual`.
- Supports dual-`v1=` signatures during webhook secret rotation.
- Enforces a replay window (`toleranceSeconds`, default `300`, bounded `0..86400`).
- Fails closed with HTTP `401` on missing/empty secret, missing/malformed header, duplicate `t=`, expired timestamp, or signature mismatch.
- Returns HTTP `400` on invalid JSON or non-object JSON payloads (`null`, arrays, or primitives).
- Returns all webhook error responses as RFC 9457 `application/problem+json` Problem Details (`{ type, title, status, detail, code }`) with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, masking internal configuration errors and handler exceptions so secrets or stack details never leak.

You can also verify raw payloads manually using the `fastify.verifyPaymosWebhook(rawBody, signatureHeader, options?)` decorator or the standalone `verifyWebhookSignature` / `constructWebhookEvent` exports.

## API Client Methods (`fastify.paymos`)

When `apiKey` and `apiSecret` are configured, `@paymos/fastify` decorates the Fastify instance with `fastify.paymos` (`PaymosClient`):

- `createInvoice(input)` — `POST /v1/invoices` (automatically omits `network` for fiat-priced invoices; retains `network` when locking a crypto-priced invoice in `USDT`, `USDC`, `USD1`, `DAI`, or `XAUT`).
- `listInvoices(filters?)` — `GET /v1/invoices` with sorted RFC 3986 query parameters.
- `getInvoice(invoiceId)` — `GET /v1/invoices/{id}`.
- `cancelInvoice(invoiceId, reason)` — `POST /v1/invoices/{id}/cancel` (requires non-empty `reason`, 1–500 UTF-16 code units).
- `createRefund({ invoice_id, mode, external_order_id })` — `POST /v1/refunds` (server-calculated `full` or `overpayment` refund with required `external_order_id`, 1–200 UTF-16 code units).
- `request({ method, path, query, body })` — low-level signed helper for any Paymos `/v1/*` endpoint.

### Error Handling

Non-2xx responses from Paymos throw `PaymosApiError`, which parses RFC 7807 Problem Details (`status`, `code`, `detail`, `field`, `errors`, `problem`, `retryAfterSeconds`).

```ts
import { PaymosApiError } from '@paymos/fastify';

try {
  await app.paymos!.createRefund({
    invoice_id: 'inv_74BPZFhr9qy9Uz2fbRkdJX',
    mode: 'full',
    external_order_id: 'refund-order-1',
  });
} catch (error) {
  if (error instanceof PaymosApiError) {
    app.log.error({ status: error.status, code: error.code, errors: error.errors }, error.detail);
  }
}
```

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Webhooks Reference](https://paymos.io/docs/webhooks)
- [Source Repository](https://github.com/Paymos-labs/fastify-paymos)

## License

MIT © 2026 Paymos Labs
