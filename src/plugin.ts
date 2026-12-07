import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import fp from 'fastify-plugin';
import {
  PaymosClient,
  PaymosConfigurationError,
  type PaymosRetryOptions,
} from './client.js';
import {
  assertValidWebhookSignature,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  parseWebhookPayload,
  parseWebhookSignatureHeader,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  verifyWebhookSignature,
  type PaymosWebhookEvent,
  type VerifyWebhookOptions,
} from './crypto.js';

const kPaymosWebhookDefaults = Symbol.for('@paymos/fastify.webhookDefaults');
const DEFAULT_WEBHOOK_PATH = '/webhooks/paymos';
const DEFAULT_WEBHOOK_BODY_LIMIT = 1_048_576; // 1 MiB

interface InternalWebhookDefaults {
  webhookSecret?: string;
  toleranceSeconds: number;
}

export interface VerifyPaymosWebhookOptions extends VerifyWebhookOptions {
  /** Override the webhook signing secret configured on the plugin instance. */
  secret?: string;
}

export type PaymosWebhookEventHandler<TData = Record<string, unknown>> = (
  event: PaymosWebhookEvent<TData>,
  request: FastifyRequest,
  reply: FastifyReply,
) => unknown | Promise<unknown>;

export interface PaymosWebhookPluginOptions<TData = Record<string, unknown>> {
  /** Route path for Paymos webhook deliveries. Defaults to `"/webhooks/paymos"`. */
  path?: string;
  /**
   * Webhook signing secret (`whsec_*`).
   * If omitted and not inherited from `@paymos/fastify`, incoming requests fail closed with HTTP `401`.
   */
  webhookSecret?: string;
  /** Allowed clock skew / replay window in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Optional clock returning Unix seconds. Useful for deterministic tests. */
  nowSeconds?: () => number;
  /** Maximum webhook body size in bytes. Defaults to `1048576` (1 MiB). */
  bodyLimit?: number;
  /** Invoked ONLY after raw-body `X-Webhook-Signature` verification and JSON object parsing succeed. */
  onEvent: PaymosWebhookEventHandler<TData>;
}

export interface PaymosFastifyOptions {
  /** Paymos Payment (`pk_test_*` / `pk_live_*`) or Payout (`rk_test_*` / `rk_live_*`) API key. */
  apiKey?: string;
  /** Paymos API secret used for canonical HMAC-SHA256 request signing. */
  apiSecret?: string;
  /** Paymos API base URL. Defaults to `"https://api.paymos.io"` for both Sandbox and Production. */
  baseUrl?: string;
  /** Per-attempt HTTP timeout in milliseconds. Defaults to `30000`. */
  timeoutMs?: number;
  /** Retry configuration for Paymos API requests, or `false` to disable retries. */
  retry?: PaymosRetryOptions | false;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry delays (useful in tests). */
  sleep?: (ms: number) => Promise<void>;
  /** Default Paymos webhook signing secret (`whsec_*`). */
  webhookSecret?: string;
  /** Default webhook replay-window tolerance in seconds (`0..86400`). Defaults to `300`. */
  webhookToleranceSeconds?: number;
  /** Optional built-in encapsulated webhook route configuration. */
  webhook?: PaymosWebhookPluginOptions;
}

declare module 'fastify' {
  interface FastifyInstance {
    /** Configured Paymos API client (present when `apiKey` and `apiSecret` are provided). */
    paymos?: PaymosClient;
    /**
     * Verifies a Paymos `X-Webhook-Signature` header over the exact raw body bytes.
     * Fails closed (`false`) on missing/empty secret, invalid header, replay skew, or mismatch.
     */
    verifyPaymosWebhook: (
      rawBody: string | Buffer | Uint8Array,
      signatureHeader: string | string[] | undefined,
      options?: VerifyPaymosWebhookOptions,
    ) => boolean;
  }
}

type FastifyWithInternalDefaults = FastifyInstance & {
  [kPaymosWebhookDefaults]?: InternalWebhookDefaults;
};

/**
 * Encapsulated Fastify 5 plugin that registers a dedicated raw-body `application/json`
 * content-type parser (`parseAs: 'buffer'`) ONLY inside its own plugin scope.
 *
 * Intentionally NOT wrapped with `fastify-plugin` so normal JSON parsing on sibling
 * and parent routes across the Fastify application remains completely untouched.
 */
export const paymosWebhookPlugin: FastifyPluginAsync<PaymosWebhookPluginOptions> = async (
  fastify,
  options,
) => {
  if (!options || typeof options.onEvent !== 'function') {
    throw new PaymosConfigurationError(
      'paymosWebhookPlugin requires an onEvent(event, request, reply) callback.',
    );
  }

  const routePath = options.path ?? DEFAULT_WEBHOOK_PATH;
  if (typeof routePath !== 'string' || !routePath.startsWith('/')) {
    throw new PaymosConfigurationError(
      'paymosWebhookPlugin path must be a non-empty string starting with "/".',
    );
  }

  const bodyLimit = options.bodyLimit ?? DEFAULT_WEBHOOK_BODY_LIMIT;
  if (!Number.isSafeInteger(bodyLimit) || bodyLimit < 1) {
    throw new PaymosConfigurationError(
      'paymosWebhookPlugin bodyLimit must be a positive integer.',
    );
  }

  const inheritedDefaults = fastify.hasDecorator(kPaymosWebhookDefaults)
    ? (fastify as FastifyWithInternalDefaults)[kPaymosWebhookDefaults]
    : undefined;

  // If `webhookSecret` is explicitly provided on options (even as "" or undefined),
  // respect it verbatim rather than falling back to parent defaults.
  const hasExplicitSecret = Object.prototype.hasOwnProperty.call(
    options,
    'webhookSecret',
  );
  const resolvedSecret = hasExplicitSecret
    ? options.webhookSecret
    : inheritedDefaults?.webhookSecret;

  const resolvedTolerance =
    options.toleranceSeconds ??
    inheritedDefaults?.toleranceSeconds ??
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  if (
    typeof resolvedTolerance !== 'number' ||
    !Number.isSafeInteger(resolvedTolerance) ||
    resolvedTolerance < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    resolvedTolerance > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `paymosWebhookPlugin toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  // Replace application/json and remove text/plain ONLY inside this encapsulated scope
  // so raw bytes reach the webhook route untouched without affecting sibling routes.
  if (fastify.hasContentTypeParser('application/json')) {
    fastify.removeContentTypeParser('application/json');
  }
  if (fastify.hasContentTypeParser('text/plain')) {
    fastify.removeContentTypeParser('text/plain');
  }
  fastify.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer', bodyLimit },
    (_request, body, done) => {
      done(null, body);
    },
  );

  fastify.post(
    routePath,
    {
      bodyLimit,
      onRequest: async (request, reply) => {
        if (typeof resolvedSecret !== 'string' || resolvedSecret.trim() === '') {
          return reply.code(401).send({
            error: 'missing_secret',
            message: 'Webhook signing secret is not configured.',
          });
        }

        const signatureHeader = request.headers['x-webhook-signature'];
        if (!parseWebhookSignatureHeader(signatureHeader)) {
          return reply.code(401).send({
            error: 'invalid_header',
            message: 'X-Webhook-Signature header is missing or malformed.',
          });
        }
      },
    },
    async (request, reply) => {
      if (typeof resolvedSecret !== 'string' || resolvedSecret.trim() === '') {
        return reply.code(401).send({
          error: 'missing_secret',
          message: 'Webhook signing secret is not configured.',
        });
      }

      const signatureHeader = request.headers['x-webhook-signature'];
      if (!parseWebhookSignatureHeader(signatureHeader)) {
        return reply.code(401).send({
          error: 'invalid_header',
          message: 'X-Webhook-Signature header is missing or malformed.',
        });
      }

      const rawBody = request.body;
      if (!Buffer.isBuffer(rawBody)) {
        return reply.code(400).send({
          error: 'invalid_payload',
          message: 'Webhook request body must be sent as application/json.',
        });
      }

      const nowSeconds =
        typeof options.nowSeconds === 'function'
          ? options.nowSeconds()
          : Math.floor(Date.now() / 1000);

      try {
        assertValidWebhookSignature(rawBody, signatureHeader, resolvedSecret, {
          toleranceSeconds: resolvedTolerance,
          nowSeconds,
        });
      } catch (error) {
        const code =
          error instanceof PaymosWebhookSignatureError
            ? error.code
            : 'signature_mismatch';
        const message =
          error instanceof PaymosWebhookSignatureError
            ? error.message
            : 'Webhook signature verification failed.';
        return reply.code(401).send({ error: code, message });
      }

      let event: PaymosWebhookEvent;
      try {
        event = parseWebhookPayload(rawBody);
      } catch (error) {
        const message =
          error instanceof PaymosWebhookPayloadError
            ? error.message
            : 'Webhook payload must be a valid JSON object.';
        return reply.code(400).send({ error: 'invalid_payload', message });
      }

      let result: unknown;
      try {
        result = await options.onEvent(event, request, reply);
      } catch (error) {
        request.log.error(
          { err: error },
          'Paymos webhook onEvent handler threw an unhandled error.',
        );
        if (reply.sent) {
          return reply;
        }
        return reply.code(500).send({
          error: 'webhook_handler_error',
          message: 'Webhook handler failed.',
        });
      }

      if (reply.sent || result === reply) {
        return reply;
      }
      if (result !== undefined) {
        return reply.send(result);
      }
      return reply.send({ received: true });
    },
  );
};

const paymosFastifyImpl: FastifyPluginAsync<PaymosFastifyOptions> = async (
  fastify,
  options = {},
) => {
  if (
    fastify.hasDecorator('paymos') ||
    fastify.hasDecorator('verifyPaymosWebhook') ||
    fastify.hasDecorator(kPaymosWebhookDefaults)
  ) {
    throw new PaymosConfigurationError(
      '@paymos/fastify has already been registered on this Fastify instance.',
    );
  }

  const hasApiKey = options.apiKey !== undefined && options.apiKey !== '';
  const hasApiSecret = options.apiSecret !== undefined && options.apiSecret !== '';

  if (hasApiKey !== hasApiSecret) {
    throw new PaymosConfigurationError(
      'Both apiKey and apiSecret must be provided together to initialize fastify.paymos.',
    );
  }

  const defaultToleranceSeconds =
    options.webhookToleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  if (
    typeof defaultToleranceSeconds !== 'number' ||
    !Number.isSafeInteger(defaultToleranceSeconds) ||
    defaultToleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    defaultToleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `webhookToleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  if (hasApiKey && hasApiSecret) {
    const client = new PaymosClient({
      apiKey: options.apiKey!,
      apiSecret: options.apiSecret!,
      baseUrl: options.baseUrl,
      timeoutMs: options.timeoutMs,
      retry: options.retry,
      fetch: options.fetch,
      clock: options.clock,
      sleep: options.sleep,
    });
    fastify.decorate('paymos', client);
  }

  fastify.decorate(kPaymosWebhookDefaults, {
    webhookSecret: options.webhookSecret,
    toleranceSeconds: defaultToleranceSeconds,
  });

  fastify.decorate(
    'verifyPaymosWebhook',
    function verifyPaymosWebhook(
      rawBody: string | Buffer | Uint8Array,
      signatureHeader: string | string[] | undefined,
      verifyOptions: VerifyPaymosWebhookOptions = {},
    ): boolean {
      const hasExplicitSecret = Object.prototype.hasOwnProperty.call(
        verifyOptions,
        'secret',
      );
      const secret = hasExplicitSecret
        ? verifyOptions.secret
        : options.webhookSecret;
      const toleranceSeconds =
        verifyOptions.toleranceSeconds ?? defaultToleranceSeconds;

      return verifyWebhookSignature(rawBody, signatureHeader, secret, {
        toleranceSeconds,
        nowSeconds: verifyOptions.nowSeconds,
      });
    },
  );

  if (options.webhook) {
    const webhookOptions: PaymosWebhookPluginOptions = {
      ...options.webhook,
      toleranceSeconds:
        options.webhook.toleranceSeconds ?? defaultToleranceSeconds,
    };
    if (
      !Object.prototype.hasOwnProperty.call(options.webhook, 'webhookSecret') &&
      options.webhookSecret !== undefined
    ) {
      webhookOptions.webhookSecret = options.webhookSecret;
    }
    // Register in an encapsulated child scope so the raw-body parser stays isolated.
    await fastify.register(paymosWebhookPlugin, webhookOptions);
  }
};

/**
 * Official Fastify 5 plugin for Paymos (`@paymos/fastify`).
 * Decorates the Fastify instance with `fastify.paymos` (when API credentials are configured)
 * and `fastify.verifyPaymosWebhook(...)`, and optionally registers the encapsulated webhook route.
 */
export const paymosFastify = fp(paymosFastifyImpl, {
  fastify: '5.x',
  name: '@paymos/fastify',
});

export default paymosFastify;
