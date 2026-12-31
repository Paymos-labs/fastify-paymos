import { createHmac } from 'node:crypto';
import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import paymosFastify, {
  assertValidWebhookSignature,
  buildCanonicalQuery,
  buildStringToSign,
  constructWebhookEvent,
  encodePathSegment,
  isValidBaseUrl,
  parseWebhookPayload,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_DEFAULT_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  paymosFastify as namedPaymosFastify,
  paymosWebhookPlugin,
  sha256BodyHash,
  signRequestHeaders,
  verifyWebhookSignature,
  type PaymosWebhookEvent,
} from '../src/index.js';

function signWebhookForTest(
  rawBody: string,
  secret: string,
  timestamp: number,
  extraV1?: string,
): string {
  const digest = createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return extraV1
    ? `t=${timestamp},v1=${extraV1},v1=${digest}`
    : `t=${timestamp},v1=${digest}`;
}

function expectProblemDetails(
  res: {
    statusCode: number;
    headers: Record<string, string | number | string[] | undefined>;
    body: string;
    json: () => unknown;
  },
  expected: {
    status: number;
    title: string;
    code: string;
    detail: string;
  },
  context?: string,
): void {
  expect(res.statusCode, context).toBe(expected.status);
  expect(String(res.headers['content-type'] ?? ''), context).toBe(
    'application/problem+json; charset=utf-8',
  );
  expect(res.headers['x-content-type-options'], context).toBe('nosniff');
  expect(res.headers['cache-control'], context).toBe('no-store');
  const parsed = res.json() as Record<string, unknown>;
  expect('error' in parsed, context).toBe(false);
  expect(Object.keys(parsed).sort(), context).toEqual([
    'code',
    'detail',
    'status',
    'title',
    'type',
  ]);
  expect(parsed, context).toEqual({
    type: `https://paymos.io/docs/errors/codes#${expected.code}`,
    title: expected.title,
    status: expected.status,
    detail: expected.detail,
    code: expected.code,
  });
}

describe('Paymos canonical product constants', () => {
  it('exposes 4 stablecoins, 1 gold-backed asset (XAUT), 13 deposit networks, and 11 withdrawal networks', () => {
    expect(PAYMOS_STABLECOINS).toEqual(['USDT', 'USDC', 'USD1', 'DAI']);
    expect(PAYMOS_GOLD_ASSETS).toEqual(['XAUT']);
    expect(PAYMOS_ACCEPTED_ASSETS).toEqual(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']);
    expect(PAYMOS_DEPOSIT_NETWORKS).toEqual([
      'TRC20',
      'ERC20',
      'BEP20',
      'POLYGON',
      'ARBITRUM',
      'OPTIMISM',
      'BASE',
      'TON',
      'AVAX',
      'SOL',
      'NEAR',
      'PLASMA',
      'SUI',
    ]);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('NEAR');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('SUI');
    expect(PAYMOS_DEFAULT_BASE_URL).toBe('https://api.paymos.io');
  });
});

describe('Canonical HMAC-SHA256 signing conformance vectors (contract.json)', () => {
  it('matches post_signing vector verbatim', () => {
    const body = '{"amount":"10.00"}';
    expect(sha256BodyHash(body)).toBe(
      'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53',
    );

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: '1700000000',
      method: 'POST',
      path: '/v1/invoices',
      query: '',
      body,
    });

    expect(signed['X-Request-Timestamp']).toBe('1700000000');
    expect(signed.signature).toBe('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
    expect(signed.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
    );
  });

  it('matches post_empty_body_signing vector verbatim with empty body_hash', () => {
    expect(sha256BodyHash('')).toBe('');
    expect(sha256BodyHash(new Uint8Array(0))).toBe('');

    const canonical = buildStringToSign(
      '1700000000',
      'POST',
      '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      '',
      '',
    );
    expect(canonical).toBe(
      '1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n',
    );

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: '1700000000',
      method: 'POST',
      path: '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      query: '',
      body: '',
    });

    expect(signed.signature).toBe('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');
    expect(signed.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
    );
  });

  it('matches get_query_signing vector verbatim with RFC 3986 sorted query', () => {
    const query = buildCanonicalQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    });
    expect(query).toBe('?limit=50&project_id=prj%2Fa&status=paid&status=paid_over');

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: '1700000000',
      method: 'GET',
      path: '/v1/invoices',
      query,
      body: '',
    });

    expect(signed.signature).toBe('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
    expect(signed.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
    );
  });
});

describe('Canonical webhook verification vectors & fail-closed checks', () => {
  const contractWebhookBody =
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
  const contractWebhookSig =
    '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
  const contractWebhookHeader =
    't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';

  it('matches contract.json dual-v1 rotation webhook vector verbatim', () => {
    expect(
      verifyWebhookSignature(
        contractWebhookBody,
        contractWebhookHeader,
        'whsec_test_secret',
        { toleranceSeconds: 300, nowSeconds: 1700000000 },
      ),
    ).toBe(true);

    const event = constructWebhookEvent<{ invoice_id: string }>(
      Buffer.from(contractWebhookBody, 'utf8'),
      `t=1700000000,v1=${contractWebhookSig}`,
      'whsec_test_secret',
      { toleranceSeconds: 300, nowSeconds: 1700000000 },
    );
    expect(event.event_id).toBe('evt_123');
    expect(event.event_type).toBe('invoice.paid');
    expect(event.data.invoice_id).toBe('inv_123');
  });

  it('verifies official TON webhook fixtures (raw and friendly addresses)', () => {
    const tonFixtures = [
      {
        name: 'invoice_raw',
        header:
          't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c',
        rawBody:
          '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expectedAddress:
          '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        name: 'invoice_friendly',
        header:
          't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3',
        rawBody:
          '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expectedAddress: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        name: 'refund_friendly',
        header:
          't=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b',
        rawBody:
          '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        expectedAddress: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        name: 'channel_deposit_v2',
        header:
          't=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f',
        rawBody:
          '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expectedAddress: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
    ];

    for (const fixture of tonFixtures) {
      const event = constructWebhookEvent<Record<string, unknown>>(
        fixture.rawBody,
        fixture.header,
        'whsec_sdk_fixture',
        { nowSeconds: 1700000000 },
      );
      const payment = event.data.payment as { address?: string } | undefined;
      const addr = payment?.address ?? (event.data.destination_address as string);
      expect(addr, fixture.name).toBe(fixture.expectedAddress);
    }
  });

  it('fails closed on empty/missing secret, duplicate/malformed t=, replay skew, and invalid options', () => {
    // Missing / empty / whitespace secret
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, undefined, {
        nowSeconds: 1700000000,
      }),
    ).toBe(false);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, '', {
        nowSeconds: 1700000000,
      }),
    ).toBe(false);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, '   ', {
        nowSeconds: 1700000000,
      }),
    ).toBe(false);

    // Duplicate t= and malformed t=
    expect(
      verifyWebhookSignature(
        contractWebhookBody,
        `t=1700000000,t=1700000000,v1=${contractWebhookSig}`,
        'whsec_test_secret',
        { nowSeconds: 1700000000 },
      ),
    ).toBe(false);
    expect(
      verifyWebhookSignature(
        contractWebhookBody,
        `t=bad,t=1700000000,v1=${contractWebhookSig}`,
        'whsec_test_secret',
        { nowSeconds: 1700000000 },
      ),
    ).toBe(false);
    expect(
      verifyWebhookSignature(
        contractWebhookBody,
        `t=-1,v1=${contractWebhookSig}`,
        'whsec_test_secret',
        { nowSeconds: 1700000000 },
      ),
    ).toBe(false);

    // Replay window boundaries (300s)
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 300,
        nowSeconds: 1700000300,
      }),
    ).toBe(true);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 300,
        nowSeconds: 1700000301,
      }),
    ).toBe(false);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 300,
        nowSeconds: 1699999699,
      }),
    ).toBe(false);

    // Bounded toleranceSeconds (0..86400)
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 0,
        nowSeconds: 1700000000,
      }),
    ).toBe(true);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 86_400,
        nowSeconds: 1700086400,
      }),
    ).toBe(true);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: -1,
        nowSeconds: 1700000000,
      }),
    ).toBe(false);
    expect(
      verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
        toleranceSeconds: 86_401,
        nowSeconds: 1700000000,
      }),
    ).toBe(false);

    // Invalid nowSeconds
    for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1700000000.5]) {
      expect(
        verifyWebhookSignature(contractWebhookBody, contractWebhookHeader, 'whsec_test_secret', {
          nowSeconds: badNow,
        }),
      ).toBe(false);
    }

    // Typed error codes on assertValidWebhookSignature
    expect(() =>
      assertValidWebhookSignature(contractWebhookBody, contractWebhookHeader, ''),
    ).toThrow(PaymosWebhookSignatureError);
  });

  it('rejects non-object JSON values (null, arrays, primitives) and malformed JSON', () => {
    for (const badPayload of ['', '{invalid', 'null', '[1,2]', '"hello"', '42', 'true']) {
      expect(() => parseWebhookPayload(badPayload)).toThrow(PaymosWebhookPayloadError);
    }
  });
});

describe('Strict anti-SSRF baseUrl validation', () => {
  it('accepts valid root HTTPS public URLs', () => {
    expect(isValidBaseUrl('https://api.paymos.io')).toBe(true);
    expect(isValidBaseUrl('https://api.paymos.io/')).toBe(true);
    expect(isValidBaseUrl('https://gateway.example.com:8443')).toBe(true);
    expect(isValidBaseUrl('https://[2606:4700:4700::1111]')).toBe(true);
  });

  it('rejects cleartext HTTP, userinfo, query/fragment, non-root paths, localhost, and private/reserved IPs', () => {
    const invalidUrls = [
      '',
      '   ',
      'https://api.paymos.io ',
      'http://api.paymos.io',
      'ftp://api.paymos.io',
      'https://user:pass@api.paymos.io',
      'https://user@api.paymos.io',
      'https://@api.paymos.io',
      'https://api.paymos.io?foo=1',
      'https://api.paymos.io?',
      'https://api.paymos.io#frag',
      'https://api.paymos.io#',
      'https://api.paymos.io/v1',
      'https://api.paymos.io/sub/path',
      'https://api.paymos.io//',
      'https://api.paymos.io:0',
      'https://localhost',
      'https://sub.localhost',
      'https://service.local',
      'https://metadata.google.internal',
      'https://printer.home.arpa',
      'https://intranet',
      'https://127.0.0.1',
      'https://127.0.0.2',
      'https://2130706433',
      'https://10.0.0.1',
      'https://172.16.0.1',
      'https://172.31.255.255',
      'https://192.168.1.1',
      'https://169.254.169.254',
      'https://100.64.0.1',
      'https://0.0.0.0',
      'https://192.0.2.1',
      'https://224.0.0.1',
      'https://255.255.255.255',
      'https://[::1]',
      'https://[::]',
      'https://[fc00::1]',
      'https://[fd12:3456::1]',
      'https://[fe80::1]',
      'https://[ff02::1]',
      'https://[2001:db8::1]',
      'https://[::ffff:127.0.0.1]',
      'https://[::ffff:169.254.169.254]',
      'https://[::ffff:10.0.0.1]',
      'https://[64:ff9b::127.0.0.1]',
    ];

    for (const url of invalidUrls) {
      expect(isValidBaseUrl(url), `expected invalid: ${url}`).toBe(false);
      expect(
        () =>
          new PaymosClient({
            apiKey: 'pk_test_key',
            apiSecret: 'sk_test_secret',
            baseUrl: url,
          }),
        `expected PaymosClient constructor to reject: ${url}`,
      ).toThrow(PaymosConfigurationError);
    }
  });
});

describe('PaymosClient API methods, validation, errors, and retries', () => {
  it('createInvoice omits network for fiat currencies and preserves network for crypto assets', async () => {
    const capturedBodies: Record<string, unknown>[] = [];
    const capturedHeaders: Headers[] = [];

    const mockFetch: typeof fetch = async (_url, init) => {
      capturedBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      capturedHeaders.push(new Headers(init?.headers));
      return new Response(
        JSON.stringify({
          invoice_id: 'inv_1',
          project_id: 'prj_1',
          status: 'awaiting_client',
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: mockFetch,
      clock: () => 1_700_000_000_000,
    });

    // Fiat-priced invoice MUST omit network even if caller passes one
    await client.createInvoice({
      project_id: 'prj_1',
      amount: '47.00',
      currency: 'USD',
      external_order_id: 'ord-fiat-1',
      network: 'TRC20',
      products: [
        {
          title: 'Studio Pro',
          description: null,
          quantity: 2,
          unit_amount: '24.50',
        },
      ],
    });

    expect(capturedBodies[0]).toEqual({
      project_id: 'prj_1',
      amount: '47.00',
      currency: 'USD',
      external_order_id: 'ord-fiat-1',
      products: [{ title: 'Studio Pro', quantity: 2, unit_amount: '24.50' }],
    });
    expect('network' in capturedBodies[0]!).toBe(false);
    expect(capturedHeaders[0]!.get('X-Request-Timestamp')).toBe('1700000000');
    expect(capturedHeaders[0]!.get('Authorization')).toMatch(
      /^HMAC-SHA256 pk_test_key:/,
    );
    expect(capturedHeaders[0]!.get('User-Agent')).toMatch(/^paymos-fastify\/\d+\.\d+\.\d+$/);

    // Crypto-priced invoice (XAUT gold-backed or USDT stablecoin) keeps network when supplied
    await client.createInvoice({
      project_id: 'prj_1',
      amount: '1.00',
      currency: 'XAUT',
      network: 'ERC20',
      external_order_id: 'ord-xaut-1',
    });

    expect(capturedBodies[1]).toEqual({
      project_id: 'prj_1',
      amount: '1.00',
      currency: 'XAUT',
      network: 'ERC20',
      external_order_id: 'ord-xaut-1',
    });

    // Reject reserved wgt_ prefix
    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'wgt_reserved',
      }),
    ).rejects.toThrow(PaymosConfigurationError);
  });

  it('listInvoices and getInvoice send signed canonical requests', async () => {
    const calls: Array<{ url: string; method: string; auth: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method ?? 'GET',
        auth: headers.get('Authorization'),
      });
      return new Response(JSON.stringify({ items: [], invoice_id: 'inv_42' }), {
        status: 200,
      });
    };

    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: mockFetch,
      clock: () => 1_700_000_000_000,
    });

    await client.listInvoices({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    });
    expect(calls[0]).toEqual({
      url: 'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
      method: 'GET',
      auth: 'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
    });

    await client.getInvoice('inv_42');
    expect(calls[1]?.url).toBe('https://api.paymos.io/v1/invoices/inv_42');
    expect(calls[1]?.method).toBe('GET');
  });

  it('cancelInvoice enforces required non-empty reason (1-500 UTF-16 code units)', async () => {
    const bodies: unknown[] = [];
    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: async (_url, init) => {
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(
          JSON.stringify({ invoice_id: 'inv_1', project_id: 'prj_1', status: 'cancelled' }),
          { status: 200 },
        );
      },
    });

    await expect(client.cancelInvoice('inv_1', '')).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice('inv_1', '   ')).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice('inv_1', 'a'.repeat(501))).rejects.toThrow(
      PaymosConfigurationError,
    );

    const okReason = 'a'.repeat(500);
    await client.cancelInvoice('inv_1', okReason);
    expect(bodies).toEqual([{ reason: okReason }]);
  });

  it('createRefund requires invoice_id, valid mode, and external_order_id (1-200 UTF-16 code units)', async () => {
    const bodies: unknown[] = [];
    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: async (_url, init) => {
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(
          JSON.stringify({
            withdrawal_id: 'wdr_1',
            invoice_id: 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            mode: 'full',
            amount: '10.00',
            currency: 'USDT',
            network: 'TRC20',
            status: 'pending',
            first_sender: 'T123',
            created_at: 1700000000,
            type: 'refund',
            project_id: 'prj_1',
          }),
          { status: 201 },
        );
      },
    });

    await expect(
      client.createRefund({
        invoice_id: 'inv_1',
        mode: 'full',
        external_order_id: '',
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      client.createRefund({
        invoice_id: 'inv_1',
        mode: 'full',
        external_order_id: '   ',
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      client.createRefund({
        invoice_id: 'inv_1',
        mode: 'full',
        external_order_id: 'x'.repeat(201),
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      client.createRefund({
        invoice_id: 'inv_1',
        mode: 'partial' as 'full',
        external_order_id: 'ref-1',
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    const maxId = 'r'.repeat(200);
    await client.createRefund({
      invoice_id: 'inv_74BPZFhr9qy9Uz2fbRkdJX',
      mode: 'overpayment',
      external_order_id: maxId,
    });
    expect(bodies).toEqual([
      {
        invoice_id: 'inv_74BPZFhr9qy9Uz2fbRkdJX',
        mode: 'overpayment',
        external_order_id: maxId,
      },
    ]);
  });

  it('parses RFC 7807 Problem Details into PaymosApiError and applies safe retry policy', async () => {
    let attempts = 0;
    const sleepCalls: number[] = [];

    const retryClient = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      retry: { maxRetries: 2, baseDelayMs: 10 },
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
      fetch: async () => {
        attempts += 1;
        if (attempts === 1) {
          return new Response('temporary outage', { status: 503 });
        }
        return new Response(
          JSON.stringify({
            type: 'about:blank',
            title: 'Bad Request',
            status: 400,
            detail: 'Validation failed.',
            code: 'validation_failed',
            errors: [{ code: 'field_required', field: 'address', message: 'Required.' }],
          }),
          { status: 400, headers: { 'Content-Type': 'application/problem+json' } },
        );
      },
    });

    await expect(retryClient.getInvoice('inv_bad')).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(PaymosApiError);
      const apiErr = err as PaymosApiError;
      expect(apiErr.status).toBe(400);
      expect(apiErr.code).toBe('validation_failed');
      expect(apiErr.errors).toEqual([
        { code: 'field_required', field: 'address', message: 'Required.' },
      ]);
      return true;
    });
    expect(attempts).toBe(2);
    expect(sleepCalls).toEqual([10]);

    // POST must NEVER retry on 500, but DOES retry on 429
    let post500Attempts = 0;
    const post500Client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => {},
      fetch: async () => {
        post500Attempts += 1;
        return new Response('server error', { status: 500 });
      },
    });
    await expect(post500Client.cancelInvoice('inv_1', 'duplicate')).rejects.toThrow(
      PaymosApiError,
    );
    expect(post500Attempts).toBe(1);

    let post429Attempts = 0;
    const post429Client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => {},
      fetch: async () => {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return new Response('rate limited', {
            status: 429,
            headers: { 'Retry-After': '1' },
          });
        }
        return new Response(
          JSON.stringify({ invoice_id: 'inv_1', project_id: 'prj_1', status: 'cancelled' }),
          { status: 200 },
        );
      },
    });
    const cancelled = await post429Client.cancelInvoice('inv_1', 'customer requested');
    expect(cancelled.status).toBe('cancelled');
    expect(post429Attempts).toBe(2);
  });

  it('sets redirect:"manual" and fails closed on 3xx and opaqueredirect without retrying or reading body (R9-A4-04)', async () => {
    for (const status of [301, 302, 307, 308]) {
      let attempts = 0;
      let bodyRead = false;
      const client = new PaymosClient({
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        retry: { maxRetries: 2, baseDelayMs: 1 },
        sleep: async () => {},
        fetch: async (_input, init) => {
          attempts += 1;
          expect(init?.redirect).toBe('manual');
          return {
            type: 'basic',
            status,
            ok: false,
            headers: new Headers({ location: 'https://evil.example/steal' }),
            body: { cancel: async () => {} },
            text: async () => {
              bodyRead = true;
              return '';
            },
          } as unknown as Response;
        },
      });
      await expect(client.getInvoice('inv_redir')).rejects.toThrow(PaymosError);
      expect(attempts).toBe(1);
      expect(bodyRead).toBe(false);
    }

    let opaqueAttempts = 0;
    let opaqueBodyRead = false;
    const opaqueClient = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => {},
      fetch: async (_input, init) => {
        opaqueAttempts += 1;
        expect(init?.redirect).toBe('manual');
        return {
          type: 'opaqueredirect',
          status: 0,
          ok: false,
          headers: new Headers(),
          body: { cancel: async () => {} },
          text: async () => {
            opaqueBodyRead = true;
            return '';
          },
        } as unknown as Response;
      },
    });
    await expect(opaqueClient.getInvoice('inv_opaque')).rejects.toThrow(PaymosError);
    expect(opaqueAttempts).toBe(1);
    expect(opaqueBodyRead).toBe(false);
  });

  it('rejects "." and ".." dot-segments in resource IDs and paths while preserving encodePathSegment("a/b") === "a%2Fb" (R9-A4-05)', async () => {
    expect(encodePathSegment('a/b')).toBe('a%2Fb');

    const fetchMock = vi.fn();
    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: fetchMock as unknown as typeof fetch,
    });

    for (const dotId of ['.', '..', ' . ', ' .. ']) {
      await expect(client.getInvoice(dotId)).rejects.toThrow(PaymosConfigurationError);
      await expect(client.cancelInvoice(dotId, 'reason')).rejects.toThrow(
        PaymosConfigurationError,
      );
    }
    await expect(client.request({ method: 'GET', path: '/v1/invoices/..' })).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.request({ method: 'GET', path: '/v1/./invoices' })).rejects.toThrow(
      PaymosConfigurationError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('Fastify 5 plugin integration tests (fastify.inject)', () => {
  const webhookSecret = 'whsec_test_secret';
  const contractRawBody =
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
  const contractSingleHeader =
    't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
  const contractDualHeader =
    't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';

  it('decorates fastify.paymos when credentials are provided and preserves sibling JSON routes', async () => {
    expect(paymosFastify).toBe(namedPaymosFastify);

    const receivedEvents: PaymosWebhookEvent[] = [];
    const app = Fastify();

    await app.register(paymosFastify, {
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      webhookSecret,
      webhook: {
        path: '/webhooks/paymos',
        nowSeconds: () => 1700000000,
        onEvent: async (event) => {
          receivedEvents.push(event);
          return { ok: true, id: event.event_id };
        },
      },
    });

    // Sibling JSON route on the SAME Fastify app must parse JSON objects normally
    app.post('/orders', async (request) => {
      return {
        isBuffer: Buffer.isBuffer(request.body),
        parsed: request.body,
      };
    });

    await app.ready();

    // fastify.paymos decoration
    expect(app.paymos).toBeInstanceOf(PaymosClient);
    expect(app.paymos?.baseUrl).toBe('https://api.paymos.io');

    // fastify.verifyPaymosWebhook decoration
    expect(
      app.verifyPaymosWebhook(contractRawBody, contractDualHeader, {
        nowSeconds: 1700000000,
      }),
    ).toBe(true);
    expect(
      app.verifyPaymosWebhook(contractRawBody, contractDualHeader, {
        secret: '',
        nowSeconds: 1700000000,
      }),
    ).toBe(false);

    // 1. Valid single-v1 webhook -> 200
    const sandboxRawBody = JSON.stringify({
      event_id: 'evt_123',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: 'inv_123', is_test: true },
    });
    const sandboxSingleHeader = signWebhookForTest(
      sandboxRawBody,
      webhookSecret,
      1700000000,
    );
    const sandboxDualHeader = `t=1700000000,v1=${'f'.repeat(64)},${sandboxSingleHeader.slice('t=1700000000,'.length)}`;

    const resSingle = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'x-webhook-signature': sandboxSingleHeader,
      },
      payload: sandboxRawBody,
    });
    expect(resSingle.statusCode).toBe(200);
    expect(resSingle.json()).toEqual({ ok: true, id: 'evt_123' });

    // 2. Valid dual-v1 rotation webhook -> 200
    const resDual = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': sandboxDualHeader,
      },
      payload: sandboxRawBody,
    });
    expect(resDual.statusCode).toBe(200);
    expect(receivedEvents).toHaveLength(2);
    expect(receivedEvents[1]?.data).toEqual({ invoice_id: 'inv_123', is_test: true });

    // 3. Sibling non-webhook JSON route MUST still receive parsed JSON object
    const siblingRes = await app.inject({
      method: 'POST',
      url: '/orders',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ order_id: 'ord_99', amount: '25.00' }),
    });
    expect(siblingRes.statusCode).toBe(200);
    expect(siblingRes.json()).toEqual({
      isBuffer: false,
      parsed: { order_id: 'ord_99', amount: '25.00' },
    });

    await app.close();
  });

  it('returns 401 for tampered, expired, duplicate-t=, missing-header, and missing-secret webhooks', async () => {
    const onEvent = vi.fn();
    let currentTime = 1700000000;

    const app = Fastify();
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/paymos',
      webhookSecret,
      nowSeconds: () => currentTime,
      onEvent,
    });
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/no-secret',
      webhookSecret: '',
      nowSeconds: () => currentTime,
      onEvent,
    });
    await app.ready();

    // Tampered payload -> 401 RFC 9457 ProblemDetails
    const resTampered = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody.replace('inv_123', 'inv_999'),
    });
    expectProblemDetails(resTampered, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });

    // Expired timestamp -> 401 RFC 9457 ProblemDetails
    currentTime = 1700000500;
    const resExpired = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resExpired, {
      status: 401,
      title: 'Unauthorized',
      code: 'timestamp_out_of_range',
      detail: 'Webhook timestamp is outside the allowed replay window.',
    });
    currentTime = 1700000000;

    // Duplicate t= -> 401 RFC 9457 ProblemDetails
    const resDupT = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': `t=1700000000,${contractSingleHeader}`,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resDupT, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    // Missing signature header -> 401 RFC 9457 ProblemDetails
    const resMissingHeader = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: { 'content-type': 'application/json' },
      payload: contractRawBody,
    });
    expectProblemDetails(resMissingHeader, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    // Missing / empty webhook secret -> fail-closed 401 masked as invalid_signature (no config leak)
    const resMissingSecret = await app.inject({
      method: 'POST',
      url: '/webhooks/no-secret',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resMissingSecret, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });
    expect(resMissingSecret.body).not.toContain('missing_secret');
    expect(resMissingSecret.body).not.toContain('not configured');
    expect(resMissingSecret.json()).toEqual(resTampered.json());

    // Missing secret + missing header matches configured-secret missing header (no probe oracle)
    const resMissingSecretNoHeader = await app.inject({
      method: 'POST',
      url: '/webhooks/no-secret',
      headers: { 'content-type': 'application/json' },
      payload: contractRawBody,
    });
    expectProblemDetails(resMissingSecretNoHeader, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    expect(onEvent).not.toHaveBeenCalled();
    await app.close();
  });

  it('returns 400 RFC 9457 ProblemDetails on signed invalid JSON, signed JSON array, signed JSON null, and signed empty body', async () => {
    const onEvent = vi.fn();
    const app = Fastify();
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/paymos',
      webhookSecret,
      nowSeconds: () => 1700000000,
      onEvent,
    });
    await app.ready();

    for (const rawPayload of ['', '{invalid json', '[1,2]', 'null']) {
      const header = signWebhookForTest(rawPayload, webhookSecret, 1700000000);
      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': header,
        },
        payload: rawPayload,
      });
      expectProblemDetails(
        res,
        {
          status: 400,
          title: 'Bad Request',
          code: 'invalid_payload',
          detail: 'Webhook payload must be a valid JSON object.',
        },
        `payload: ${rawPayload}`,
      );
    }

    expect(onEvent).not.toHaveBeenCalled();
    await app.close();
  });

  it('verifies TON webhook fixture end-to-end via fastify.inject()', async () => {
    const tonRawBody =
      '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}';
    const tonHeader =
      't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3';

    let capturedEvent: PaymosWebhookEvent | undefined;
    const app = Fastify();
    await app.register(paymosFastify, {
      webhookSecret: 'whsec_sdk_fixture',
    });
    // Without apiKey/apiSecret, fastify.paymos is not decorated
    expect(app.paymos).toBeUndefined();

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/ton',
      nowSeconds: () => 1700000000,
      onEvent: async (event) => {
        capturedEvent = event;
      },
    });
    await app.ready();

    const res = await app.inject({
      method: 'POST',
      url: '/webhooks/ton',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': tonHeader,
      },
      payload: tonRawBody,
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ received: true });
    expect(capturedEvent?.event_id).toBe('evt_invoice_friendly');
    expect(
      (capturedEvent?.data as { payment?: { address?: string } }).payment?.address,
    ).toBe('UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA');

    await app.close();
  });

  it('rejects partial API credentials on paymosFastify registration', async () => {
    const app = Fastify();
    await expect(
      app.register(paymosFastify, { apiKey: 'pk_test_only' }),
    ).rejects.toThrow(PaymosConfigurationError);
    await app.close();
  });
});

describe('Hostile audit security regressions', () => {
  const webhookSecret = 'whsec_test_secret';
  const contractRawBody =
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
  const contractSingleHeader =
    't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';

  it('blocks IPv6, non-canonical IPv4, dot, port, and bracket SSRF bypasses in baseUrl', () => {
    // Valid canonical public URLs remain accepted
    expect(isValidBaseUrl('https://api.paymos.io')).toBe(true);
    expect(isValidBaseUrl('https://api.paymos.io/')).toBe(true);
    expect(isValidBaseUrl('https://8.8.8.8')).toBe(true);
    expect(isValidBaseUrl('https://example.xn--p1ai')).toBe(true);
    expect(isValidBaseUrl('https://[2606:4700:4700::1111]:443')).toBe(true);

    const bypassUrls = [
      // Trailing / leading / consecutive dots & dot-segment paths
      'https://api.paymos.io.',
      'https://api.paymos.io..',
      'https://.api.paymos.io',
      'https://api..paymos.io',
      'https://api.paymos.io/foo/..',
      'https://api.paymos.io/.',
      // Port bypasses
      'https://api.paymos.io:0',
      'https://api.paymos.io:0443',
      'https://api.paymos.io:65536',
      'https://api.paymos.io:',
      // Bracket abuses
      'https://[api.paymos.io]',
      'https://api.paymos.io]',
      'https://api.[paymos].io',
      // Non-canonical IPv4 encodings
      'https://0x08080808',
      'https://010.010.010.010',
      'https://8.8.2056',
      'https://134744072',
      'https://8.8.8.8.',
      'https://08.8.8.8',
      // Non-Global-Unicast and special-purpose IPv6
      'https://[::127.0.0.1]',
      'https://[::ffff:8.8.8.8]',
      'https://[64:ff9b::8.8.8.8]',
      'https://[64:ff9b:1::1]',
      'https://[100::1]',
      'https://[1000::1]',
      'https://[4000::1]',
      'https://[e000::1]',
      'https://[2001::1]',
      'https://[2001:2::1]',
      'https://[2001:10::1]',
      'https://[2001:20::1]',
      'https://[2002:0808:0808::1]',
      'https://[3fff::1]',
      'https://[3fff:0fff::1]',
      // Invalid / numeric TLD
      'https://host.123',
      'https://host.1a',
    ];

    for (const url of bypassUrls) {
      expect(isValidBaseUrl(url), `expected SSRF bypass blocked: ${url}`).toBe(false);
    }
  });

  it('rejects CR/LF/NUL/colon/whitespace in apiKey, control chars in apiSecret, and invalid timestamps', () => {
    const badKeys = [
      'pk_test_key\r\nX-Injected: 1',
      'pk_test_key\nfoo',
      'pk_test_key\0null',
      'pk_test:colon',
      'pk_test space',
      ' pk_test_key',
      'pk_test_key ',
    ];

    for (const badKey of badKeys) {
      expect(
        () => new PaymosClient({ apiKey: badKey, apiSecret: 'sk_test_secret' }),
        `client should reject apiKey: ${JSON.stringify(badKey)}`,
      ).toThrow(PaymosConfigurationError);

      expect(
        () =>
          signRequestHeaders({
            apiKey: badKey,
            apiSecret: 'sk_test_secret',
            timestamp: 1700000000,
            method: 'GET',
            path: '/v1/invoices',
          }),
        `signRequestHeaders should reject apiKey: ${JSON.stringify(badKey)}`,
      ).toThrow(TypeError);
    }

    for (const badSecret of ['sk_test\r\n', 'sk_test\0', 'sk_test\n']) {
      expect(
        () => new PaymosClient({ apiKey: 'pk_test_key', apiSecret: badSecret }),
      ).toThrow(PaymosConfigurationError);

      expect(() =>
        signRequestHeaders({
          apiKey: 'pk_test_key',
          apiSecret: badSecret,
          timestamp: 1700000000,
          method: 'GET',
          path: '/v1/invoices',
        }),
      ).toThrow(TypeError);
    }

    for (const badTs of [
      -1,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      '01700000000',
      '-10',
      '1700000000\r\n',
      'abc',
    ]) {
      expect(() =>
        signRequestHeaders({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          timestamp: badTs,
          method: 'GET',
          path: '/v1/invoices',
        }),
      ).toThrow(TypeError);
    }
  });

  it('blocks authority-hijack and malformed paths in PaymosClient.request()', async () => {
    const mockFetch = vi.fn<typeof fetch>();
    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: mockFetch,
    });

    const badPaths = [
      '@evil.com/steal',
      '.evil.com/steal',
      '//evil.com/steal',
      '/v1/invoices?injected=1',
      '/v1/invoices#fragment',
      '/v1/invoices\r\nX-Injected: 1',
      '/v1/invoices with space',
      '/\\evil.com',
      '',
    ];

    for (const path of badPaths) {
      await expect(
        client.request({ method: 'GET', path }),
        `expected request() to reject path: ${JSON.stringify(path)}`,
      ).rejects.toThrow(PaymosConfigurationError);
    }
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('validates decimal amounts, uppercases currency/network, accepts unit_amount "0.00", and rejects non-array products', async () => {
    const captured: Record<string, unknown>[] = [];
    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      fetch: async (_url, init) => {
        captured.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(
          JSON.stringify({ invoice_id: 'inv_1', project_id: 'prj_1', status: 'awaiting_client' }),
          { status: 201 },
        );
      },
    });

    // Reject invalid amounts
    for (const badAmount of [
      '0',
      '0.00',
      '-10.00',
      '+10.00',
      '010.00',
      '1e5',
      '10.',
      '.50',
      'abc',
      '1' + '0'.repeat(20),
      '1.' + '0'.repeat(19),
    ]) {
      await expect(
        client.createInvoice({
          project_id: 'prj_1',
          amount: badAmount,
          currency: 'USD',
          external_order_id: 'ord-bad-amt',
        }),
        `expected bad amount rejected: ${badAmount}`,
      ).rejects.toThrow(PaymosConfigurationError);
    }

    // Reject non-array products
    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-bad-prod',
        products: { title: 'oops' } as unknown as never[],
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Reject negative unit_amount
    await expect(
      client.createInvoice({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-bad-unit',
        products: [{ title: 'Item', quantity: 1, unit_amount: '-1.00' }],
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Accept unit_amount "0.00", uppercase lowercase currency, omit network for fiat
    await client.createInvoice({
      project_id: 'prj_1',
      amount: '15.00',
      currency: 'usd',
      network: 'trc20',
      external_order_id: 'ord-zero-unit',
      products: [{ title: 'Free Bonus', quantity: 1, unit_amount: '0.00' }],
    });
    expect(captured[0]).toEqual({
      project_id: 'prj_1',
      amount: '15.00',
      currency: 'USD',
      external_order_id: 'ord-zero-unit',
      products: [{ title: 'Free Bonus', quantity: 1, unit_amount: '0.00' }],
    });
    expect('network' in captured[0]!).toBe(false);

    // Uppercase lowercase crypto currency + lowercase network
    await client.createInvoice({
      project_id: 'prj_1',
      amount: '25.50',
      currency: 'usdt',
      network: 'trc20',
      external_order_id: 'ord-crypto-upper',
    });
    expect(captured[1]).toEqual({
      project_id: 'prj_1',
      amount: '25.50',
      currency: 'USDT',
      network: 'TRC20',
      external_order_id: 'ord-crypto-upper',
    });
  });

  it('rejects double registration of paymosFastify and invalid toleranceSeconds on paymosWebhookPlugin', async () => {
    const app = Fastify();
    await app.register(paymosFastify, { webhookSecret });
    await expect(app.register(paymosFastify, { webhookSecret })).rejects.toThrow(
      PaymosConfigurationError,
    );
    await app.close();

    for (const badTolerance of [-1, 86_401, Number.NaN, 12.5]) {
      const badApp = Fastify();
      await expect(
        badApp.register(paymosWebhookPlugin, {
          webhookSecret,
          toleranceSeconds: badTolerance,
          onEvent: () => {},
        }),
      ).rejects.toThrow(PaymosConfigurationError);
      await badApp.close();
    }
  });

  it('rejects text/plain, enforces bodyLimit (413), fails closed with 401 on missing CT / wrong header / duplicate headers / leading-zero t=', async () => {
    const onEvent = vi.fn();
    const app = Fastify();

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/paymos',
      webhookSecret,
      bodyLimit: 200,
      nowSeconds: () => 1700000000,
      onEvent,
    });

    // Sibling text/plain route remains unaffected by webhook scope removal
    app.post('/notes', async (req) => ({ body: req.body }));
    await app.ready();

    // 1. Signed text/plain -> 415 Unsupported Media Type RFC 9457 ProblemDetails (never accepted or echoed)
    const resTextPlain = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'text/plain; canary=DO_NOT_REFLECT',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resTextPlain, {
      status: 415,
      title: 'Unsupported Media Type',
      code: 'unsupported_media_type',
      detail: 'Webhook requests must use Content-Type: application/json.',
    });
    expect(resTextPlain.body).not.toContain('DO_NOT_REFLECT');

    // Sibling text/plain route still works!
    const siblingText = await app.inject({
      method: 'POST',
      url: '/notes',
      headers: { 'content-type': 'text/plain' },
      payload: 'hello sibling',
    });
    expect(siblingText.statusCode).toBe(200);
    expect(siblingText.json()).toEqual({ body: 'hello sibling' });

    // 2. Oversized signed JSON payload exceeding bodyLimit -> 413 RFC 9457 ProblemDetails
    const bigPayload = JSON.stringify({
      event_id: 'evt_big',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: 1700000000,
      data: { padding: 'x'.repeat(300) },
    });
    const bigSig = signWebhookForTest(bigPayload, webhookSecret, 1700000000);
    const resTooLarge = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': bigSig,
      },
      payload: bigPayload,
    });
    expectProblemDetails(resTooLarge, {
      status: 413,
      title: 'Payload Too Large',
      code: 'payload_too_large',
      detail: 'Webhook request body exceeds the maximum allowed size.',
    });

    // 3. Missing Content-Type + no auth -> fail-closed 401 RFC 9457 ProblemDetails (not 400!)
    const resMissingCtNoAuth = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
    });
    expectProblemDetails(resMissingCtNoAuth, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    // 3b. Missing Content-Type + empty body + valid-format signature -> 400 RFC 9457 ProblemDetails
    const resMissingCtSigned = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'x-webhook-signature': contractSingleHeader,
      },
    });
    expectProblemDetails(resMissingCtSigned, {
      status: 400,
      title: 'Bad Request',
      code: 'invalid_payload',
      detail: 'Webhook request body must be sent as application/json.',
    });

    // 4. Wrong header name x-paymos-signature is never accepted -> 401 RFC 9457 ProblemDetails
    const wrongHeaderName = 'x-paymos-signature'; // never accepted
    const resWrongHeader = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        [wrongHeaderName]: contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resWrongHeader, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    // 5. Duplicate X-Webhook-Signature header array -> 401 RFC 9457 ProblemDetails
    const resDupHeaderArray = await app.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': [contractSingleHeader, contractSingleHeader],
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resDupHeaderArray, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'X-Webhook-Signature header is missing or malformed.',
    });

    // 6. Leading-zero t=, malformed duplicate t=, and unknown empty segment -> 401 RFC 9457 ProblemDetails
    for (const badSigHeader of [
      `t=01700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b`,
      `t=bad,${contractSingleHeader}`,
      `${contractSingleHeader},extra=`,
    ]) {
      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': badSigHeader,
        },
        payload: contractRawBody,
      });
      expectProblemDetails(
        res,
        {
          status: 401,
          title: 'Unauthorized',
          code: 'invalid_header',
          detail: 'X-Webhook-Signature header is missing or malformed.',
        },
        `bad header: ${badSigHeader}`,
      );
    }

    expect(onEvent).not.toHaveBeenCalled();
    await app.close();
  });

  it('preserves custom onEvent HTTP status codes (202) and does not leak internal error messages on throw', async () => {
    const app = Fastify();

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/accepted-return',
      webhookSecret,
      nowSeconds: () => 1700000000,
      onEvent: async (event, _req, reply) => {
        reply.code(202);
        return { queued: true, id: event.event_id };
      },
    });

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/accepted-reply',
      webhookSecret,
      nowSeconds: () => 1700000000,
      onEvent: async (event, _req, reply) => {
        return reply.code(202).send({ sent: true, id: event.event_id });
      },
    });

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/throws',
      webhookSecret,
      nowSeconds: () => 1700000000,
      onEvent: async () => {
        throw new Error('INTERNAL_DB_SECRET_LEAK_TOKEN_999');
      },
    });

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/bad-clock',
      webhookSecret,
      nowSeconds: () => Number.NaN,
      onEvent: async () => ({ ok: true }),
    });

    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/throwing-clock',
      webhookSecret,
      nowSeconds: () => {
        throw new Error('INTERNAL_CLOCK_SECRET_LEAK_777');
      },
      onEvent: async () => ({ ok: true }),
    });

    // Sibling route error handler remains completely isolated from paymosWebhookPlugin
    app.setErrorHandler((_err, _req, reply) => {
      return reply.code(418).send({ customSiblingHandler: true });
    });
    app.get('/sibling-err', async () => {
      throw new Error('sibling boom');
    });

    await app.ready();

    const sandboxRawBody = JSON.stringify({
      event_id: 'evt_123',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: 'inv_123', is_test: true },
    });
    const sandboxSingleHeader = signWebhookForTest(
      sandboxRawBody,
      webhookSecret,
      1700000000,
    );

    const res202Return = await app.inject({
      method: 'POST',
      url: '/webhooks/accepted-return',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': sandboxSingleHeader,
      },
      payload: sandboxRawBody,
    });
    expect(res202Return.statusCode).toBe(202);
    expect(res202Return.json()).toEqual({ queued: true, id: 'evt_123' });

    const res202Reply = await app.inject({
      method: 'POST',
      url: '/webhooks/accepted-reply',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': sandboxSingleHeader,
      },
      payload: sandboxRawBody,
    });
    expect(res202Reply.statusCode).toBe(202);
    expect(res202Reply.json()).toEqual({ sent: true, id: 'evt_123' });

    const resThrows = await app.inject({
      method: 'POST',
      url: '/webhooks/throws',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': sandboxSingleHeader,
      },
      payload: sandboxRawBody,
    });
    expectProblemDetails(resThrows, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_error',
      detail: 'Webhook handler failed.',
    });
    expect(resThrows.body).not.toContain('INTERNAL_DB_SECRET_LEAK_TOKEN_999');
    expect(resThrows.body).not.toContain(webhookSecret);

    // Invalid runtime clock (triggers invalid_options) -> masked as invalid_signature on 401
    const resBadClock = await app.inject({
      method: 'POST',
      url: '/webhooks/bad-clock',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resBadClock, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });
    expect(resBadClock.body).not.toContain('invalid_options');
    expect(resBadClock.body).not.toContain('nowSeconds');

    // Throwing runtime clock -> masked as invalid_signature on 401 without leaking error.message
    const resThrowingClock = await app.inject({
      method: 'POST',
      url: '/webhooks/throwing-clock',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': contractSingleHeader,
      },
      payload: contractRawBody,
    });
    expectProblemDetails(resThrowingClock, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });
    expect(resThrowingClock.body).not.toContain('INTERNAL_CLOCK_SECRET_LEAK_777');

    // Sibling route keeps its own error handler unaffected by webhook plugin encapsulation
    const resSiblingErr = await app.inject({
      method: 'GET',
      url: '/sibling-err',
    });
    expect(resSiblingErr.statusCode).toBe(418);
    expect(resSiblingErr.json()).toEqual({ customSiblingHandler: true });

    await app.close();
  });

  it('enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test before onEvent (R10-A5-02)', async () => {
    // 1. Static config mismatch rejects registration with PaymosConfigurationError
    const mismatchLiveApp = Fastify();
    await expect(
      mismatchLiveApp.register(paymosFastify, {
        apiKey: 'pk_live_key',
        apiSecret: 'sk_live_secret',
        webhookSecret: 'whsec_test_wrong',
      }),
    ).rejects.toThrow(PaymosConfigurationError);
    await mismatchLiveApp.close();

    const mismatchTestApp = Fastify();
    await expect(
      mismatchTestApp.register(paymosFastify, {
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        webhookSecret: 'whsec_live_wrong',
      }),
    ).rejects.toThrow(PaymosConfigurationError);
    await mismatchTestApp.close();

    const childMismatchApp = Fastify();
    await childMismatchApp.register(paymosFastify, {
      apiKey: 'pk_live_key',
      apiSecret: 'sk_live_secret',
    });
    await expect(
      childMismatchApp.register(paymosWebhookPlugin, {
        webhookSecret: 'whsec_test_child',
        onEvent: () => {},
      }),
    ).rejects.toThrow(PaymosConfigurationError);
    await childMismatchApp.close();

    // 2. Runtime strict boolean data.is_test parity on live & unprefixed-with-apiKey routes
    const onEvent = vi.fn();
    const liveSecret = 'whsec_live_fastify_1';
    const genericSecret = 'whsec_generic_fastify_1';
    const app = Fastify();
    await app.register(paymosFastify, {
      apiKey: 'pk_live_key',
      apiSecret: 'sk_live_secret',
      webhookSecret: liveSecret,
      webhook: {
        path: '/webhooks/live',
        nowSeconds: () => 1700000000,
        onEvent,
      },
    });
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/generic-live',
      webhookSecret: genericSecret,
      nowSeconds: () => 1700000000,
      onEvent,
    });
    await app.ready();

    // verifyPaymosWebhook fails closed when explicit override secret prefix conflicts with pk_live_
    const testBody = JSON.stringify({
      event_id: 'evt_env_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: 'inv_1', is_test: true },
    });
    expect(
      app.verifyPaymosWebhook(
        testBody,
        signWebhookForTest(testBody, 'whsec_test_other', 1700000000),
        { secret: 'whsec_test_other', nowSeconds: 1700000000 },
      ),
    ).toBe(false);

    // Sandbox event (is_test: true), missing is_test, and non-boolean is_test -> HTTP 403 environment_mismatch before onEvent
    for (const badData of [
      { invoice_id: 'inv_1', is_test: true },
      { invoice_id: 'inv_1' },
      { invoice_id: 'inv_1', is_test: 'false' },
      { invoice_id: 'inv_1', is_test: 0 },
      { invoice_id: 'inv_1', is_test: null },
    ]) {
      const body = JSON.stringify({
        event_id: 'evt_bad_env',
        event_type: 'invoice.paid',
        version: 1,
        occurred_at: 1700000000,
        data: badData,
      });
      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/live',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': signWebhookForTest(body, liveSecret, 1700000000),
        },
        payload: body,
      });
      expectProblemDetails(res, {
        status: 403,
        title: 'Forbidden',
        code: 'environment_mismatch',
        detail:
          'Webhook event environment (data.is_test) does not match the configured Paymos environment.',
      });
    }
    expect(onEvent).not.toHaveBeenCalled();

    // Valid live event (is_test: false) on both prefixed & generic-unprefixed secret with inherited pk_live_ passes
    const validLiveBody = JSON.stringify({
      event_id: 'evt_live_ok',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: 'inv_ok', is_test: false },
    });
    const okRes1 = await app.inject({
      method: 'POST',
      url: '/webhooks/live',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhookForTest(validLiveBody, liveSecret, 1700000000),
      },
      payload: validLiveBody,
    });
    expect(okRes1.statusCode).toBe(200);

    const okRes2 = await app.inject({
      method: 'POST',
      url: '/webhooks/generic-live',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhookForTest(validLiveBody, genericSecret, 1700000000),
      },
      payload: validLiveBody,
    });
    expect(okRes2.statusCode).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(2);

    await app.close();
  });
});
