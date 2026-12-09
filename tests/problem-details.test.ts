import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { PaymosWebhookErrorCode } from '../src/crypto.js';

const mockAssertValidWebhookSignature = vi.fn();
const mockParseWebhookPayload = vi.fn();

vi.mock('../src/crypto.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/crypto.js')>();
  return {
    ...actual,
    assertValidWebhookSignature: (...args: unknown[]) =>
      mockAssertValidWebhookSignature(...args),
    parseWebhookPayload: (...args: unknown[]) => mockParseWebhookPayload(...args),
  };
});

import {
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
} from '../src/crypto.js';
import { paymosWebhookPlugin } from '../src/plugin.js';

const WEBHOOK_SECRET = 'whsec_test_secret';
const VALID_HEADER =
  't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
const VALID_RAW_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';

describe('RFC 9457 ProblemDetails error.message leak prevention', () => {
  afterEach(() => {
    mockAssertValidWebhookSignature.mockReset();
    mockParseWebhookPayload.mockReset();
  });

  it('never leaks error.message from any PaymosWebhookSignatureError code or generic Error and masks internal config codes', async () => {
    const cases: Array<{
      label: string;
      errorFactory: (canary: string) => Error;
      expectedCode: string;
      expectedDetail: string;
      forbiddenSubstrings?: string[];
    }> = [
      {
        label: 'missing_secret (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('missing_secret', canary),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
        forbiddenSubstrings: ['missing_secret'],
      },
      {
        label: 'invalid_options (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_options', canary),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
        forbiddenSubstrings: ['invalid_options'],
      },
      {
        label: 'invalid_body (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_body', canary),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
        forbiddenSubstrings: ['invalid_body'],
      },
      {
        label: 'signature_mismatch',
        errorFactory: (canary) =>
          new PaymosWebhookSignatureError('signature_mismatch', canary),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
        forbiddenSubstrings: ['signature_mismatch'],
      },
      {
        label: 'invalid_header',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_header', canary),
        expectedCode: 'invalid_header',
        expectedDetail: 'X-Webhook-Signature header is missing or malformed.',
      },
      {
        label: 'timestamp_out_of_range',
        errorFactory: (canary) =>
          new PaymosWebhookSignatureError('timestamp_out_of_range', canary),
        expectedCode: 'timestamp_out_of_range',
        expectedDetail: 'Webhook timestamp is outside the allowed replay window.',
      },
      {
        label: 'unexpected PaymosWebhookSignatureError unknown runtime code',
        errorFactory: (canary) =>
          new PaymosWebhookSignatureError(
            'internal_runtime_secret_code' as PaymosWebhookErrorCode,
            canary,
          ),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
        forbiddenSubstrings: ['internal_runtime_secret_code'],
      },
      {
        label: 'arbitrary non-Paymos Error',
        errorFactory: (canary) => new Error(canary),
        expectedCode: 'invalid_signature',
        expectedDetail: 'Webhook signature verification failed.',
      },
    ];

    const onEvent = vi.fn();
    const app = Fastify();
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/paymos',
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: () => 1700000000,
      onEvent,
    });
    await app.ready();

    for (let i = 0; i < cases.length; i += 1) {
      const testCase = cases[i]!;
      const canary = `SENSITIVE_SIG_LEAK_CANARY_${i}_whsec_live_supersecret`;
      mockAssertValidWebhookSignature.mockImplementationOnce(() => {
        throw testCase.errorFactory(canary);
      });

      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': VALID_HEADER,
        },
        payload: VALID_RAW_BODY,
      });

      expect(res.statusCode, testCase.label).toBe(401);
      expect(res.headers['content-type'], testCase.label).toBe(
        'application/problem+json; charset=utf-8',
      );
      expect(res.headers['x-content-type-options'], testCase.label).toBe('nosniff');
      expect(res.headers['cache-control'], testCase.label).toBe('no-store');
      expect(res.body, testCase.label).not.toContain(canary);
      expect(res.body, testCase.label).not.toContain(WEBHOOK_SECRET);
      for (const forbidden of testCase.forbiddenSubstrings ?? []) {
        expect(res.body, `${testCase.label} forbidden=${forbidden}`).not.toContain(
          forbidden,
        );
      }

      const body = res.json() as Record<string, unknown>;
      expect('error' in body, testCase.label).toBe(false);
      expect(body, testCase.label).toEqual({
        type: `https://paymos.io/docs/errors/codes#${testCase.expectedCode}`,
        title: 'Unauthorized',
        status: 401,
        detail: testCase.expectedDetail,
        code: testCase.expectedCode,
      });
    }

    expect(onEvent).not.toHaveBeenCalled();
    await app.close();
  });

  it('never leaks error.message from PaymosWebhookPayloadError or generic parse Error', async () => {
    const onEvent = vi.fn();
    const app = Fastify();
    await app.register(paymosWebhookPlugin, {
      path: '/webhooks/paymos',
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: () => 1700000000,
      onEvent,
    });
    await app.ready();

    const payloadErrors = [
      {
        label: 'PaymosWebhookPayloadError',
        canary: 'SENSITIVE_PAYLOAD_PARSER_LEAK_TOKEN_AAA',
        create: (msg: string) => new PaymosWebhookPayloadError(msg),
      },
      {
        label: 'generic SyntaxError / Error',
        canary: 'SENSITIVE_JSON_POSITION_LEAK_TOKEN_BBB',
        create: (msg: string) => new SyntaxError(msg),
      },
    ];

    for (const item of payloadErrors) {
      mockAssertValidWebhookSignature.mockReturnValueOnce({ timestamp: 1700000000 });
      mockParseWebhookPayload.mockImplementationOnce(() => {
        throw item.create(item.canary);
      });

      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': VALID_HEADER,
        },
        payload: VALID_RAW_BODY,
      });

      expect(res.statusCode, item.label).toBe(400);
      expect(res.headers['content-type'], item.label).toBe(
        'application/problem+json; charset=utf-8',
      );
      expect(res.headers['x-content-type-options'], item.label).toBe('nosniff');
      expect(res.headers['cache-control'], item.label).toBe('no-store');
      expect(res.body, item.label).not.toContain(item.canary);

      const body = res.json() as Record<string, unknown>;
      expect('error' in body, item.label).toBe(false);
      expect(body, item.label).toEqual({
        type: 'https://paymos.io/docs/errors/codes#invalid_payload',
        title: 'Bad Request',
        status: 400,
        detail: 'Webhook payload must be a valid JSON object.',
        code: 'invalid_payload',
      });
    }

    expect(onEvent).not.toHaveBeenCalled();
    await app.close();
  });
});
