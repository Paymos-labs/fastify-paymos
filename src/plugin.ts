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
  PaymosWebhookSignatureError,
  verifyWebhookSignature,
  type PaymosWebhookEvent,
  type VerifyWebhookOptions,
} from './crypto.js';

const kPaymosWebhookDefaults = Symbol.for('@paymos/fastify.webhookDefaults');
const DEFAULT_WEBHOOK_PATH = '/webhooks/paymos';
const DEFAULT_WEBHOOK_BODY_LIMIT = 1_048_576; // 1 MiB

type PaymosEnvironment = 'live' | 'test';

function classifyCredentialEnvironment(value: unknown): PaymosEnvironment | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (/^(?:pk|rk|sk|whsec)_live_/i.test(trimmed)) {
    return 'live';
  }
  if (/^(?:pk|rk|sk|whsec)_test_/i.test(trimmed)) {
    return 'test';
  }
  return null;
}

function parseExplicitEnvironment(
  rawValue: unknown,
): { present: boolean; value: PaymosEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null };
  }
  if (typeof rawValue !== 'string') {
    return { present: true, value: null };
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized === '') {
    return { present: false, value: null };
  }
  if (normalized === 'live' || normalized === 'production' || normalized === 'prod') {
    return { present: true, value: 'live' };
  }
  if (normalized === 'test' || normalized === 'sandbox') {
    return { present: true, value: 'test' };
  }
  return { present: true, value: null };
}

function resolveConsistentEnvironment(
  sources: {
    environment?: unknown;
    apiKey?: unknown;
    apiSecret?: unknown;
    inheritedEnvironment?: PaymosEnvironment | null;
    webhookSecret?: unknown;
  },
  contextLabel: string,
): { configuredEnvironment: PaymosEnvironment | null; expectedEnvironment: PaymosEnvironment | null } {
  const parsedEnv = parseExplicitEnvironment(sources.environment);
  if (parsedEnv.present && parsedEnv.value === null) {
    throw new PaymosConfigurationError(
      `${contextLabel} environment must be "production"/"live" or "sandbox"/"test".`,
    );
  }

  const configuredCandidates: PaymosEnvironment[] = [];
  if (parsedEnv.value !== null) {
    configuredCandidates.push(parsedEnv.value);
  }
  const apiKeyEnv = classifyCredentialEnvironment(sources.apiKey);
  if (apiKeyEnv !== null) {
    configuredCandidates.push(apiKeyEnv);
  }
  const apiSecretEnv = classifyCredentialEnvironment(sources.apiSecret);
  if (apiSecretEnv !== null) {
    configuredCandidates.push(apiSecretEnv);
  }
  if (sources.inheritedEnvironment) {
    configuredCandidates.push(sources.inheritedEnvironment);
  }

  let configuredEnvironment: PaymosEnvironment | null = null;
  for (const candidate of configuredCandidates) {
    if (configuredEnvironment !== null && configuredEnvironment !== candidate) {
      throw new PaymosConfigurationError(
        `${contextLabel} credentials and environment settings belong to different Paymos environments (live vs test).`,
      );
    }
    configuredEnvironment = candidate;
  }

  const secretEnv = classifyCredentialEnvironment(sources.webhookSecret);
  if (
    configuredEnvironment !== null &&
    secretEnv !== null &&
    configuredEnvironment !== secretEnv
  ) {
    throw new PaymosConfigurationError(
      `${contextLabel} webhookSecret prefix (whsec_${secretEnv}_*) conflicts with the configured Paymos ${configuredEnvironment} environment.`,
    );
  }

  return {
    configuredEnvironment,
    expectedEnvironment: configuredEnvironment ?? secretEnv,
  };
}

const HTTP_TITLES = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  422: 'Unprocessable Content',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
} as const;

type ProblemStatus = keyof typeof HTTP_TITLES;

interface PublicWebhookProblem {
  readonly code: string;
  readonly detail: string;
}

const DEFAULT_SIGNATURE_PROBLEM: PublicWebhookProblem = {
  code: 'invalid_signature',
  detail: 'Webhook signature verification failed.',
};

function mapSignatureErrorToProblem(error: unknown): PublicWebhookProblem {
  if (error instanceof PaymosWebhookSignatureError) {
    switch (error.code) {
      case 'invalid_header':
        return {
          code: 'invalid_header',
          detail: 'X-Webhook-Signature header is missing or malformed.',
        };
      case 'timestamp_out_of_range':
        return {
          code: 'timestamp_out_of_range',
          detail: 'Webhook timestamp is outside the allowed replay window.',
        };
      case 'missing_secret':
      case 'invalid_options':
      case 'invalid_body':
      case 'signature_mismatch':
        return DEFAULT_SIGNATURE_PROBLEM;
      default: {
        const _exhaustive: never = error.code;
        void _exhaustive;
        return DEFAULT_SIGNATURE_PROBLEM;
      }
    }
  }
  return DEFAULT_SIGNATURE_PROBLEM;
}

function sendProblem(
  reply: FastifyReply,
  status: ProblemStatus,
  code: string,
  detail: string,
): FastifyReply {
  return reply
    .code(status)
    .type('application/problem+json; charset=utf-8')
    .header('x-content-type-options', 'nosniff')
    .header('cache-control', 'no-store')
    .send({
      type: `https://paymos.io/docs/errors/codes#${code}`,
      title: HTTP_TITLES[status],
      status,
      detail,
      code,
    });
}

interface InternalWebhookDefaults {
  webhookSecret?: string;
  toleranceSeconds: number;
  environment?: PaymosEnvironment | null;
}

export interface VerifyPaymosWebhookOptions extends VerifyWebhookOptions {
  /** Override the webhook signing secret configured on the plugin instance. */
  secret?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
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
  /** Optional Paymos API key (`pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`) for webhook environment parity checks. */
  apiKey?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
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
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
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

  const { expectedEnvironment } = resolveConsistentEnvironment(
    {
      environment: options.environment,
      apiKey: options.apiKey,
      inheritedEnvironment: inheritedDefaults?.environment ?? null,
      webhookSecret: resolvedSecret,
    },
    'paymosWebhookPlugin',
  );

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

  fastify.setErrorHandler((error, request, reply) => {
    if (reply.sent) {
      return reply;
    }

    const statusCode =
      error !== null && typeof error === 'object'
        ? (error as { statusCode?: unknown }).statusCode
        : undefined;

    if (statusCode === 415) {
      return sendProblem(
        reply,
        415,
        'unsupported_media_type',
        'Webhook requests must use Content-Type: application/json.',
      );
    }
    if (statusCode === 413) {
      return sendProblem(
        reply,
        413,
        'payload_too_large',
        'Webhook request body exceeds the maximum allowed size.',
      );
    }
    if (statusCode === 400) {
      return sendProblem(
        reply,
        400,
        'invalid_payload',
        'Webhook request body must be valid application/json.',
      );
    }
    if (statusCode === 401) {
      return sendProblem(
        reply,
        401,
        DEFAULT_SIGNATURE_PROBLEM.code,
        DEFAULT_SIGNATURE_PROBLEM.detail,
      );
    }

    request.log.error(
      { err: error },
      'Paymos webhook route encountered an unhandled error.',
    );
    return sendProblem(
      reply,
      500,
      'webhook_handler_error',
      'Webhook handler failed.',
    );
  });

  fastify.post(
    routePath,
    {
      bodyLimit,
      onRequest: async (request, reply) => {
        const signatureHeader = request.headers['x-webhook-signature'];
        if (!parseWebhookSignatureHeader(signatureHeader)) {
          return sendProblem(
            reply,
            401,
            'invalid_header',
            'X-Webhook-Signature header is missing or malformed.',
          );
        }

        if (typeof resolvedSecret !== 'string' || resolvedSecret.trim() === '') {
          return sendProblem(
            reply,
            401,
            DEFAULT_SIGNATURE_PROBLEM.code,
            DEFAULT_SIGNATURE_PROBLEM.detail,
          );
        }
      },
    },
    async (request, reply) => {
      const signatureHeader = request.headers['x-webhook-signature'];
      if (!parseWebhookSignatureHeader(signatureHeader)) {
        return sendProblem(
          reply,
          401,
          'invalid_header',
          'X-Webhook-Signature header is missing or malformed.',
        );
      }

      if (typeof resolvedSecret !== 'string' || resolvedSecret.trim() === '') {
        return sendProblem(
          reply,
          401,
          DEFAULT_SIGNATURE_PROBLEM.code,
          DEFAULT_SIGNATURE_PROBLEM.detail,
        );
      }

      const rawBody = request.body;
      if (!Buffer.isBuffer(rawBody)) {
        return sendProblem(
          reply,
          400,
          'invalid_payload',
          'Webhook request body must be sent as application/json.',
        );
      }

      try {
        const nowSeconds =
          typeof options.nowSeconds === 'function'
            ? options.nowSeconds()
            : Math.floor(Date.now() / 1000);

        assertValidWebhookSignature(rawBody, signatureHeader, resolvedSecret, {
          toleranceSeconds: resolvedTolerance,
          nowSeconds,
        });
      } catch (error) {
        const problem = mapSignatureErrorToProblem(error);
        return sendProblem(reply, 401, problem.code, problem.detail);
      }

      let event: PaymosWebhookEvent;
      try {
        event = parseWebhookPayload(rawBody);
      } catch {
        return sendProblem(
          reply,
          400,
          'invalid_payload',
          'Webhook payload must be a valid JSON object.',
        );
      }

      if (expectedEnvironment !== null) {
        const eventData =
          event.data !== null &&
          typeof event.data === 'object' &&
          !Array.isArray(event.data)
            ? (event.data as Record<string, unknown>)
            : null;
        const expectedIsTest = expectedEnvironment === 'test';
        if (
          !eventData ||
          !Object.prototype.hasOwnProperty.call(eventData, 'is_test') ||
          typeof eventData.is_test !== 'boolean' ||
          eventData.is_test !== expectedIsTest
        ) {
          return sendProblem(
            reply,
            403,
            'environment_mismatch',
            'Webhook event environment (data.is_test) does not match the configured Paymos environment.',
          );
        }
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
        return sendProblem(
          reply,
          500,
          'webhook_handler_error',
          'Webhook handler failed.',
        );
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

  const { configuredEnvironment } = resolveConsistentEnvironment(
    {
      environment: options.environment,
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
      webhookSecret: options.webhookSecret,
    },
    '@paymos/fastify',
  );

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
    environment: configuredEnvironment,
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

      try {
        resolveConsistentEnvironment(
          {
            environment: verifyOptions.environment,
            inheritedEnvironment: configuredEnvironment,
            webhookSecret: secret,
          },
          'verifyPaymosWebhook',
        );
      } catch {
        return false;
      }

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
