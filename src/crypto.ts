import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;

export type QueryParamValue =
  | string
  | number
  | readonly (string | number)[]
  | null
  | undefined;

export type QueryParams = Record<string, QueryParamValue>;

export type PaymosWebhookErrorCode =
  | 'missing_secret'
  | 'invalid_options'
  | 'invalid_body'
  | 'invalid_header'
  | 'timestamp_out_of_range'
  | 'signature_mismatch';

export class PaymosWebhookSignatureError extends Error {
  readonly code: PaymosWebhookErrorCode;

  constructor(code: PaymosWebhookErrorCode, message: string) {
    super(message);
    this.name = 'PaymosWebhookSignatureError';
    this.code = code;
  }
}

export class PaymosWebhookPayloadError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'PaymosWebhookPayloadError';
  }
}

export interface VerifyWebhookOptions {
  /** Allowed clock skew / replay window in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Current Unix timestamp in seconds. Defaults to `Math.floor(Date.now() / 1000)`. */
  nowSeconds?: number;
}

export interface ParsedWebhookSignature {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: string;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export interface SignRequestInput {
  apiKey: string;
  apiSecret: string;
  timestamp: string | number;
  method: string;
  path: string;
  query?: string;
  body?: string | Uint8Array;
}

export interface SignedRequestHeaders {
  Authorization: string;
  'X-Request-Timestamp': string;
  signature: string;
  stringToSign: string;
}

function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Encodes a single URI path segment per RFC 3986.
 */
export function encodePathSegment(value: string): string {
  return rfc3986Encode(value);
}

/**
 * Builds a canonical RFC 3986 query string with sorted keys and sorted repeated values.
 * Returns `""` when empty or `"?..."` with a leading question mark when non-empty.
 */
export function buildCanonicalQuery(params: QueryParams): string {
  const parts: string[] = [];
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const key of keys) {
    const raw = params[key];
    if (raw === undefined || raw === null) {
      continue;
    }

    const values = Array.isArray(raw)
      ? [...raw].map(String).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      : [String(raw)];

    if (values.length === 0) {
      throw new TypeError(`Paymos query filter "${key}" cannot be an empty array.`);
    }

    for (const val of values) {
      if (val === '') {
        throw new TypeError(`Paymos query filter "${key}" cannot be empty.`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(val)}`);
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

/**
 * Computes lowercase hex SHA-256 of the exact request body bytes.
 * Returns the empty string `""` for an empty body (never the hash of an empty string).
 */
export function sha256BodyHash(body: string | Uint8Array = ''): string {
  if (typeof body === 'string') {
    if (body.length === 0) {
      return '';
    }
    return createHash('sha256').update(body, 'utf8').digest('hex');
  }

  if (body.byteLength === 0) {
    return '';
  }
  return createHash('sha256').update(body).digest('hex');
}

/**
 * Builds the canonical Paymos string-to-sign:
 * `"{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}"`.
 */
export function buildStringToSign(
  timestamp: string | number,
  method: string,
  path: string,
  query = '',
  body: string | Uint8Array = '',
): string {
  const bodyHash = sha256BodyHash(body);
  return `${String(timestamp)}\n${method.toUpperCase()}\n${path}\n${query}\n${bodyHash}`;
}

/**
 * Computes the base64-encoded HMAC-SHA256 signature for a Paymos canonical string-to-sign.
 */
export function signCanonicalString(apiSecret: string, stringToSign: string): string {
  if (
    typeof apiSecret !== 'string' ||
    apiSecret.trim() === '' ||
    /[\u0000-\u001f\u007f]/.test(apiSecret)
  ) {
    throw new TypeError(
      'Paymos apiSecret must be a non-empty string without control characters.',
    );
  }
  return createHmac('sha256', apiSecret).update(stringToSign, 'utf8').digest('base64');
}

function normalizeCanonicalTimestamp(timestamp: string | number): string {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError(
        'Paymos request timestamp must be a non-negative safe integer.',
      );
    }
    return String(timestamp);
  }
  if (typeof timestamp === 'string') {
    if (!/^(?:0|[1-9]\d*)$/.test(timestamp)) {
      throw new TypeError(
        'Paymos request timestamp must be a canonical non-negative integer string.',
      );
    }
    const parsed = Number(timestamp);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new TypeError(
        'Paymos request timestamp must be a non-negative safe integer.',
      );
    }
    return timestamp;
  }
  throw new TypeError(
    'Paymos request timestamp must be a non-negative safe integer or integer string.',
  );
}

/**
 * Computes the canonical `Authorization` and `X-Request-Timestamp` headers for a Paymos API request.
 */
export function signRequestHeaders(input: SignRequestInput): SignedRequestHeaders {
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    /[\u0000-\u001f\u007f\s:]/.test(input.apiKey)
  ) {
    throw new TypeError(
      'Paymos apiKey must be a non-empty string without whitespace, colons, or control characters.',
    );
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    /[\u0000-\u001f\u007f]/.test(input.apiSecret)
  ) {
    throw new TypeError(
      'Paymos apiSecret must be a non-empty string without control characters.',
    );
  }

  const timestampStr = normalizeCanonicalTimestamp(input.timestamp);
  const query = input.query ?? '';
  const body = input.body ?? '';
  const stringToSign = buildStringToSign(timestampStr, input.method, input.path, query, body);
  const signature = signCanonicalString(input.apiSecret, stringToSign);

  return {
    Authorization: `HMAC-SHA256 ${input.apiKey}:${signature}`,
    'X-Request-Timestamp': timestampStr,
    signature,
    stringToSign,
  };
}

function toRawBuffer(rawBody: unknown): Buffer | null {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8');
  }
  return null;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={hex}` with optional dual-`v1=` rotation).
 * Returns `null` on missing, malformed, or duplicate `t=` segments.
 */
export function parseWebhookSignatureHeader(
  header: string | string[] | undefined,
): ParsedWebhookSignature | null {
  if (typeof header !== 'string' || header.trim() === '') {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(',')) {
    const part = rawPart.trim();
    if (part === '') {
      return null;
    }

    const eqIndex = part.indexOf('=');
    if (eqIndex < 1) {
      return null;
    }

    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (key === '' || value === '') {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1) {
        return null;
      }
      if (!/^(?:0|[1-9]\d*)$/.test(value)) {
        return null;
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return null;
      }
      timestamp = parsed;
    } else if (key === 'v1') {
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Verifies a Paymos webhook `X-Webhook-Signature` header over the exact raw request body bytes.
 * Fails closed by throwing `PaymosWebhookSignatureError` on any invalid secret, options, header,
 * replay window skew, or HMAC mismatch.
 */
export function assertValidWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: VerifyWebhookOptions = {},
): { readonly timestamp: number } {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new PaymosWebhookSignatureError(
      'missing_secret',
      'Webhook signing secret is not configured.',
    );
  }

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds;

  if (
    typeof toleranceSeconds !== 'number' ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const nowSeconds =
    options.nowSeconds === undefined
      ? Math.floor(Date.now() / 1000)
      : options.nowSeconds;

  if (
    typeof nowSeconds !== 'number' ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 0
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      'Webhook nowSeconds must be a non-negative integer Unix timestamp.',
    );
  }

  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new PaymosWebhookSignatureError(
      'invalid_body',
      'Webhook rawBody must be a string, Buffer, or Uint8Array.',
    );
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (!parsed) {
    throw new PaymosWebhookSignatureError(
      'invalid_header',
      'X-Webhook-Signature header is missing or malformed.',
    );
  }

  if (Math.abs(nowSeconds - parsed.timestamp) > toleranceSeconds) {
    throw new PaymosWebhookSignatureError(
      'timestamp_out_of_range',
      'Webhook timestamp is outside the allowed replay window.',
    );
  }

  const expected = createHmac('sha256', secret)
    .update(`${parsed.timestamp}.`)
    .update(bodyBuffer)
    .digest();

  let matched = false;
  for (const sig of parsed.signatures) {
    if (!/^[0-9a-fA-F]{64}$/.test(sig)) {
      continue;
    }
    const candidate = Buffer.from(sig, 'hex');
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      matched = true;
    }
  }

  if (!matched) {
    throw new PaymosWebhookSignatureError(
      'signature_mismatch',
      'Webhook signature does not match payload.',
    );
  }

  return { timestamp: parsed.timestamp };
}

/**
 * Verifies a Paymos webhook `X-Webhook-Signature` header over raw body bytes.
 * Always fails closed, returning `false` on empty/missing secret, malformed/duplicate `t=`,
 * invalid options/`nowSeconds`, expired timestamps, or mismatched signatures.
 */
export function verifyWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: VerifyWebhookOptions = {},
): boolean {
  try {
    assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parses a verified raw webhook body into a plain JSON object.
 * Rejects malformed JSON as well as non-object JSON values (`null`, arrays, strings, numbers, booleans).
 */
export function parseWebhookPayload<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
): PaymosWebhookEvent<TData> {
  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null || bodyBuffer.byteLength === 0) {
    throw new PaymosWebhookPayloadError('Webhook payload cannot be empty.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyBuffer.toString('utf8'));
  } catch (error) {
    throw new PaymosWebhookPayloadError('Webhook payload is not valid JSON.', {
      cause: error,
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError(
      'Webhook payload must be a JSON object (arrays, null, and primitives are rejected).',
    );
  }

  return parsed as PaymosWebhookEvent<TData>;
}

/**
 * Verifies the `X-Webhook-Signature` header first and then parses the raw JSON object payload.
 */
export function constructWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: VerifyWebhookOptions = {},
): PaymosWebhookEvent<TData> {
  assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
  return parseWebhookPayload<TData>(rawBody);
}
