import { isIP } from 'node:net';
import {
  buildCanonicalQuery,
  encodePathSegment,
  signRequestHeaders,
  type QueryParams,
} from './crypto.js';

export const PAYMOS_DEFAULT_BASE_URL = 'https://api.paymos.io';
export const PAYMOS_USER_AGENT = 'paymos-fastify/1.0.1';
export const PAYMOS_DEFAULT_TIMEOUT_MS = 30_000;
export const PAYMOS_DEFAULT_MAX_RETRIES = 2;
export const PAYMOS_DEFAULT_BASE_DELAY_MS = 150;
const PAYMOS_MAX_RETRY_DELAY_MS = 30_000;

/** The 4 accepted stablecoins on Paymos. */
export const PAYMOS_STABLECOINS = ['USDT', 'USDC', 'USD1', 'DAI'] as const;

/** The 1 accepted gold-backed asset on Paymos. */
export const PAYMOS_GOLD_ASSETS = ['XAUT'] as const;

/** All 5 accepted crypto assets on Paymos (4 stablecoins + 1 gold-backed asset XAUT). */
export const PAYMOS_ACCEPTED_ASSETS = [
  'USDT',
  'USDC',
  'USD1',
  'DAI',
  'XAUT',
] as const;

/** All 13 mainnet deposit networks supported by Paymos. */
export const PAYMOS_DEPOSIT_NETWORKS = [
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
] as const;

/** All 11 mainnet withdrawal networks supported by Paymos (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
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
  'PLASMA',
] as const;

export const PAYMOS_REFUND_MODES = ['full', 'overpayment'] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldAsset = (typeof PAYMOS_GOLD_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];

const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_ACCEPTED_ASSETS);
const REFUND_MODE_SET = new Set<string>(PAYMOS_REFUND_MODES);
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function isAcceptedPaymosAsset(currency: string): boolean {
  return ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase());
}

export class PaymosError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class PaymosConfigurationError extends PaymosError {}

export interface PaymosProblemError {
  code: string;
  field?: string | null;
  message: string;
}

export interface PaymosProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
  field?: string | null;
  errors?: PaymosProblemError[];
  trace_id?: string;
}

export function parseProblemDetails(rawBody: string): PaymosProblemDetails | null {
  if (!rawBody || rawBody.trim() === '') {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  const obj = parsed as Record<string, unknown>;
  const problem: PaymosProblemDetails = {};
  if (typeof obj.type === 'string') problem.type = obj.type;
  if (typeof obj.title === 'string') problem.title = obj.title;
  if (typeof obj.status === 'number' && Number.isInteger(obj.status)) {
    problem.status = obj.status;
  }
  if (typeof obj.detail === 'string') problem.detail = obj.detail;
  if (typeof obj.code === 'string') problem.code = obj.code;
  if (typeof obj.field === 'string' || obj.field === null) {
    problem.field = obj.field;
  }
  if (typeof obj.trace_id === 'string') problem.trace_id = obj.trace_id;
  if (Array.isArray(obj.errors)) {
    problem.errors = obj.errors
      .filter(
        (item): item is Record<string, unknown> =>
          item !== null && typeof item === 'object' && !Array.isArray(item),
      )
      .map((item) => {
        const entry: PaymosProblemError = {
          code: typeof item.code === 'string' ? item.code : '',
          message: typeof item.message === 'string' ? item.message : '',
        };
        if (typeof item.field === 'string' || item.field === null) {
          entry.field = item.field;
        }
        return entry;
      });
  }

  return problem;
}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly code: string;
  readonly detail: string;
  readonly field: string | null;
  readonly errors: readonly PaymosProblemError[];
  readonly problem: PaymosProblemDetails | null;
  readonly responseBody: string;
  readonly headers: Headers;

  constructor(status: number, responseBody: string, headers: Headers = new Headers()) {
    const problem = parseProblemDetails(responseBody);
    const detail =
      problem?.detail ||
      problem?.title ||
      problem?.code ||
      responseBody ||
      'Empty response';
    super(`Paymos API ${status}: ${detail}`);
    this.status = status;
    this.code = problem?.code ?? '';
    this.detail = detail;
    this.field = problem?.field ?? null;
    this.errors = problem?.errors ?? [];
    this.problem = problem;
    this.responseBody = responseBody;
    this.headers = headers;
  }

  get retryAfterSeconds(): number | null {
    const raw = this.headers.get('retry-after');
    if (!raw) {
      return null;
    }
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      return Number(trimmed);
    }
    const parsedDate = Date.parse(trimmed);
    return Number.isNaN(parsedDate)
      ? null
      : Math.max(0, Math.ceil((parsedDate - Date.now()) / 1000));
  }
}

function isRestrictedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (
    a < 0 || a > 255 ||
    b < 0 || b > 255 ||
    c < 0 || c > 255 ||
    d < 0 || d > 255
  ) {
    return true;
  }

  if (a === 0) return true; // 0.0.0.0/8 unspecified / this network
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved & broadcast

  return false;
}

function isRestrictedIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return true;
  }
  const octets = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  return isRestrictedIpv4Octets(
    octets[0] ?? -1,
    octets[1] ?? -1,
    octets[2] ?? -1,
    octets[3] ?? -1,
  );
}

function parseIpv6Groups(ip: string): number[] | null {
  const lower = ip.toLowerCase();
  if (lower.includes('%')) {
    return null;
  }

  let work = lower;
  let ipv4Tail: number[] | null = null;
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const v4Part = work.slice(lastColon + 1);
    const octets = v4Part.split('.');
    if (octets.length !== 4 || octets.some((o) => !/^\d+$/.test(o))) {
      return null;
    }
    const nums = octets.map(Number);
    if (nums.some((n) => n < 0 || n > 255)) {
      return null;
    }
    ipv4Tail = [((nums[0]! << 8) | nums[1]!) >>> 0, ((nums[2]! << 8) | nums[3]!) >>> 0];
    work = work.slice(0, lastColon);
    if (work === ':') {
      work = '::';
    } else if (work.endsWith(':')) {
      work += ':';
    }
  }

  const doubleColonParts = work.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) {
        return null;
      }
      out.push(Number.parseInt(token, 16));
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0] ?? '');
  const right = doubleColonParts.length === 2 ? parseSide(doubleColonParts[1] ?? '') : null;
  if (left === null || (doubleColonParts.length === 2 && right === null)) {
    return null;
  }

  const targetLen = ipv4Tail ? 6 : 8;
  let groups: number[];
  if (doubleColonParts.length === 2) {
    const missing = targetLen - left.length - (right?.length ?? 0);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...new Array<number>(missing).fill(0), ...(right ?? [])];
  } else {
    if (left.length !== targetLen) {
      return null;
    }
    groups = left;
  }

  if (ipv4Tail) {
    groups.push(...ipv4Tail);
  }
  return groups.length === 8 ? groups : null;
}

function isRestrictedIpv6(ip: string): boolean {
  const g = parseIpv6Groups(ip);
  if (g === null) {
    return true;
  }

  const g0 = g[0]!;
  const g1 = g[1]!;

  // Allow ONLY IANA Global Unicast (2000::/3). Immediately blocks ::/128, ::1,
  // ::127.0.0.1, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64,
  // fc00::/7, fe80::/10, fec0::/10, ff00::/8, 1000::/4, 4000::/2, etc.
  if ((g0 & 0xe000) !== 0x2000) {
    return true;
  }

  // Inside 2000::/3, unconditionally reject special-purpose allocations:
  // 2001::/23 IETF protocol assignments (Teredo, benchmarking, ORCHID, ORCHIDv2)
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0) {
    return true;
  }

  // 2001:db8::/32 documentation (RFC 3849)
  if (g0 === 0x2001 && g1 === 0x0db8) {
    return true;
  }

  // 2002::/16 6to4 (unconditionally rejected)
  if (g0 === 0x2002) {
    return true;
  }

  // 3fff::/20 documentation (RFC 9637)
  if (g0 === 0x3fff && (g1 & 0xf000) === 0) {
    return true;
  }

  return false;
}

/**
 * Strict anti-SSRF validator for Paymos API `baseUrl`.
 * Allows ONLY root `https://` public hosts (no `http://`, no userinfo, no query/fragment,
 * no non-root paths, no non-canonical IPv4 forms, only Global Unicast IPv6, and no localhost,
 * single-label, private, loopback, link-local, or reserved IPs).
 */
export function isValidBaseUrl(value: string): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  if (value !== value.trim()) {
    return false;
  }
  if (/[\u0000-\u001f\u007f\s\\?#]/.test(value)) {
    return false;
  }
  if (!/^https:\/\//i.test(value)) {
    return false;
  }

  const afterScheme = value.slice('https://'.length);
  const slashIndex = afterScheme.indexOf('/');
  const rawAuthority = slashIndex === -1 ? afterScheme : afterScheme.slice(0, slashIndex);
  const rawPath = slashIndex === -1 ? '' : afterScheme.slice(slashIndex);

  if (rawAuthority === '' || rawAuthority.includes('@')) {
    return false;
  }
  // Reject any non-root raw path BEFORE new URL() (blocks /foo/.., /., //, /v1)
  if (rawPath !== '' && rawPath !== '/') {
    return false;
  }

  let rawAuthorityHost: string;
  let rawPort: string | undefined;
  let isBracketed = false;

  if (rawAuthority.startsWith('[')) {
    const bracketMatch = /^\[([^\[\]]+)\](?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!bracketMatch) {
      return false;
    }
    rawAuthorityHost = bracketMatch[1]!;
    rawPort = bracketMatch[2];
    isBracketed = true;
    if (rawAuthorityHost.includes('%') || isIP(rawAuthorityHost) !== 6) {
      return false;
    }
  } else {
    if (rawAuthority.includes('[') || rawAuthority.includes(']')) {
      return false;
    }
    const hostPortMatch = /^([^:\[\]]+)(?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!hostPortMatch) {
      return false;
    }
    rawAuthorityHost = hostPortMatch[1]!;
    rawPort = hostPortMatch[2];
    // Reject leading dot, trailing dot, or consecutive dots on raw host before new URL()
    if (
      rawAuthorityHost.startsWith('.') ||
      rawAuthorityHost.endsWith('.') ||
      rawAuthorityHost.includes('..')
    ) {
      return false;
    }
  }

  if (rawPort !== undefined) {
    // Reject port 0, leading-zero ports (e.g. 0443), and out-of-range ports
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) {
      return false;
    }
    const portNum = Number(rawPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return false;
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:') {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    return false;
  }
  if (parsed.pathname !== '/') {
    return false;
  }
  if (parsed.port !== '') {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return false;
    }
  }

  const parsedHostLower = parsed.hostname.toLowerCase();
  if (parsedHostLower === '' || parsedHostLower.includes('%')) {
    return false;
  }

  const parsedBareHost =
    parsedHostLower.startsWith('[') && parsedHostLower.endsWith(']')
      ? parsedHostLower.slice(1, -1)
      : parsedHostLower;

  const ipVersion = isIP(parsedBareHost);
  if (ipVersion === 4) {
    if (isBracketed) {
      return false;
    }
    // Enforce canonical 4-octet decimal IPv4 matching raw authority host (no hex/octal/shorthand/integer)
    if (rawAuthorityHost !== parsedBareHost) {
      return false;
    }
    const octets = rawAuthorityHost.split('.');
    if (octets.length !== 4 || octets.some((o) => !/^(?:0|[1-9]\d{0,2})$/.test(o))) {
      return false;
    }
    return !isRestrictedIpv4(parsedBareHost);
  }

  if (ipVersion === 6) {
    if (!isBracketed) {
      return false;
    }
    return !isRestrictedIpv6(parsedBareHost);
  }

  if (isBracketed) {
    return false;
  }

  // DNS hostname: do NOT strip trailing dot; require valid multi-label domain + ICANN TLD
  const dnsHost = parsedBareHost;
  if (
    dnsHost === '' ||
    dnsHost.length > 253 ||
    dnsHost.startsWith('.') ||
    dnsHost.endsWith('.') ||
    dnsHost.includes('..')
  ) {
    return false;
  }

  const labels = dnsHost.split('.');
  if (labels.length < 2) {
    return false;
  }
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }

  if (
    dnsHost === 'localhost' ||
    dnsHost.endsWith('.localhost') ||
    dnsHost.endsWith('.local') ||
    dnsHost.endsWith('.internal') ||
    dnsHost.endsWith('.home.arpa') ||
    dnsHost.endsWith('.localdomain') ||
    dnsHost.endsWith('.lan') ||
    dnsHost.endsWith('.arpa')
  ) {
    return false;
  }

  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return false;
  }

  return true;
}

export function normalizeBaseUrl(value: string): string {
  if (!isValidBaseUrl(value)) {
    throw new PaymosConfigurationError(
      'Invalid baseUrl: must be a root https:// URL pointing to a public host without userinfo, query, fragment, or path.',
    );
  }
  return value.endsWith('/') ? value.slice(0, -1) : value;
}

export interface PaymosRetryOptions {
  /** Maximum number of retry attempts. Defaults to `2`. */
  maxRetries?: number;
  /** Initial exponential backoff delay in milliseconds. Defaults to `150`. */
  baseDelayMs?: number;
}

export interface PaymosClientOptions {
  /** Paymos Payment (`pk_test_*` / `pk_live_*`) or Payout (`rk_test_*` / `rk_live_*`) API key. */
  apiKey: string;
  /** Paymos API secret used for HMAC-SHA256 signing. */
  apiSecret: string;
  /** Paymos API base URL. Defaults to `"https://api.paymos.io"` for both Sandbox and Production. */
  baseUrl?: string;
  /** Per-attempt timeout in milliseconds. Defaults to `30000`. */
  timeoutMs?: number;
  /** Retry configuration, or `false` to disable retries. */
  retry?: PaymosRetryOptions | false;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry delays (useful in tests). */
  sleep?: (ms: number) => Promise<void>;
}

export interface PaymosRequestOptions {
  method: 'GET' | 'POST' | 'HEAD' | 'OPTIONS';
  path: string;
  query?: QueryParams;
  body?: unknown;
  maxRetries?: number;
}

export interface PaymosInvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional network lock for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: PaymosDepositNetwork | (string & {});
  customer_fee_percent?: number;
  client_id?: string;
  products?: readonly PaymosInvoiceProduct[] | null;
}

export interface ListInvoicesInput {
  project_id?: string;
  status?: string | readonly string[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
  limit?: number;
  cursor?: string;
}

export interface CreateRefundInput {
  invoice_id: string;
  mode: PaymosRefundMode;
  /** Required idempotency key (1–200 UTF-16 code units). */
  external_order_id: string;
}

export interface PaymosInvoiceOrder {
  external_id?: string;
  amount?: string;
  currency?: string;
  products?: PaymosInvoiceProduct[];
  [key: string]: unknown;
}

export interface PaymosInvoice {
  invoice_id: string;
  project_id: string;
  status: string;
  is_final?: boolean;
  is_test?: boolean;
  payment_url?: string;
  order?: PaymosInvoiceOrder;
  created_at?: number;
  updated_at?: number;
  [key: string]: unknown;
}

export interface PaymosInvoiceListResponse {
  items: PaymosInvoice[];
  next_cursor?: string | null;
  [key: string]: unknown;
}

export interface PaymosRefund {
  withdrawal_id: string;
  invoice_id: string;
  mode: PaymosRefundMode;
  amount: string;
  currency: string;
  network: string;
  status: string;
  first_sender: string;
  created_at: number;
  type: string;
  project_id: string;
  [key: string]: unknown;
}

function requireNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function requireResourceId(value: unknown, fieldName: string): string {
  const trimmed = requireNonEmptyString(value, fieldName);
  if (trimmed === '.' || trimmed === '..') {
    throw new PaymosConfigurationError(
      `${fieldName} must not be a "." or ".." dot-segment.`,
    );
  }
  return trimmed;
}

function defaultSleep(ms: number): Promise<void> {
  return ms <= 0
    ? Promise.resolve()
    : new Promise((resolve) => {
        setTimeout(resolve, ms);
      });
}

function parseRetryAfterMs(headerValue: string | null, nowMs: number): number | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed) * 1000;
  }
  const dateMs = Date.parse(trimmed);
  return Number.isNaN(dateMs) ? null : Math.max(0, dateMs - nowMs);
}

function shouldRetryStatus(method: string, status: number): boolean {
  if (status === 429) {
    return method === 'POST' || IDEMPOTENT_METHODS.has(method);
  }
  return status >= 500 && status <= 599 && IDEMPOTENT_METHODS.has(method);
}

const DECIMAL_AMOUNT_REGEX = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;

function validateDecimalAmount(
  value: unknown,
  fieldName: string,
  options: { allowZero: boolean },
): string {
  const trimmed = requireNonEmptyString(value, fieldName);
  if (!DECIMAL_AMOUNT_REGEX.test(trimmed) || !Number.isFinite(Number(trimmed))) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a valid decimal string with up to 20 integer digits and 18 fractional digits.`,
    );
  }
  if (!options.allowZero && !/[1-9]/.test(trimmed)) {
    throw new PaymosConfigurationError(`${fieldName} must be greater than zero.`);
  }
  return trimmed;
}

function normalizeProduct(product: PaymosInvoiceProduct): Record<string, unknown> {
  if (product === null || typeof product !== 'object' || Array.isArray(product)) {
    throw new PaymosConfigurationError('Each item in products must be an object.');
  }
  const title = requireNonEmptyString(product.title, 'products[].title');
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new PaymosConfigurationError('products[].quantity must be a positive integer.');
  }
  const unitAmount = validateDecimalAmount(
    product.unit_amount,
    'products[].unit_amount',
    { allowZero: true },
  );
  const out: Record<string, unknown> = {
    title,
    quantity: product.quantity,
    unit_amount: unitAmount,
  };
  if (typeof product.description === 'string') {
    out.description = product.description;
  }
  return out;
}

export class PaymosClient {
  private readonly apiKey: string;
  private readonly apiSecret: string;
  readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly baseDelayMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly clock: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== 'object') {
      throw new PaymosConfigurationError('PaymosClient options are required.');
    }

    if (
      typeof options.apiKey !== 'string' ||
      options.apiKey.length === 0 ||
      /[\u0000-\u001f\u007f\s:]/.test(options.apiKey)
    ) {
      throw new PaymosConfigurationError(
        'apiKey must be a non-empty string without whitespace, colons, or control characters.',
      );
    }
    if (
      typeof options.apiSecret !== 'string' ||
      options.apiSecret.trim().length === 0 ||
      /[\u0000-\u001f\u007f]/.test(options.apiSecret)
    ) {
      throw new PaymosConfigurationError(
        'apiSecret must be a non-empty string without control characters.',
      );
    }

    this.apiKey = options.apiKey;
    this.apiSecret = options.apiSecret;
    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_DEFAULT_BASE_URL);

    const timeoutMs = options.timeoutMs ?? PAYMOS_DEFAULT_TIMEOUT_MS;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
      throw new PaymosConfigurationError('timeoutMs must be a positive integer.');
    }
    this.timeoutMs = timeoutMs;

    const maxRetries =
      options.retry === false
        ? 0
        : (options.retry?.maxRetries ?? PAYMOS_DEFAULT_MAX_RETRIES);
    const baseDelayMs =
      options.retry === false
        ? 0
        : (options.retry?.baseDelayMs ?? PAYMOS_DEFAULT_BASE_DELAY_MS);

    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0) {
      throw new PaymosConfigurationError('retry.maxRetries must be a non-negative integer.');
    }
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError('retry.baseDelayMs must be a non-negative integer.');
    }
    this.maxRetries = maxRetries;
    this.baseDelayMs = baseDelayMs;

    const fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
      throw new PaymosConfigurationError('A Fetch implementation is required.');
    }
    this.fetchImpl = fetchImpl;
    this.clock = options.clock ?? Date.now;
    this.sleep = options.sleep ?? defaultSleep;
  }

  /**
   * Sends a signed Paymos Merchant API request using canonical HMAC-SHA256 signing,
   * RFC 7807 error parsing, and the contract-compliant retry policy.
   */
  async request<T = Record<string, unknown>>(options: PaymosRequestOptions): Promise<T> {
    if (
      typeof options.path !== 'string' ||
      !options.path.startsWith('/') ||
      options.path.startsWith('//') ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(options.path) ||
      /[?#\\\u0000-\u001f\u007f\s]/.test(options.path)
    ) {
      throw new PaymosConfigurationError(
        'Request path must start with a single "/" and cannot contain dot-segments, whitespace, control characters, backslashes, "?", or "#".',
      );
    }

    const method = options.method.toUpperCase();
    const queryString = options.query ? buildCanonicalQuery(options.query) : '';
    const bodyString = options.body === undefined ? '' : JSON.stringify(options.body);
    const url = `${this.baseUrl}${options.path}${queryString}`;
    const maxRetries = options.maxRetries ?? this.maxRetries;

    let attempt = 0;

    while (true) {
      const timestamp = Math.floor(this.clock() / 1000);
      const signed = signRequestHeaders({
        apiKey: this.apiKey,
        apiSecret: this.apiSecret,
        timestamp,
        method,
        path: options.path,
        query: queryString,
        body: bodyString,
      });

      const headers = new Headers({
        Authorization: signed.Authorization,
        'X-Request-Timestamp': signed['X-Request-Timestamp'],
        Accept: 'application/json',
        'User-Agent': PAYMOS_USER_AGENT,
      });
      if (bodyString !== '') {
        headers.set('Content-Type', 'application/json');
      }

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => controller.abort(), this.timeoutMs);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method,
          headers,
          signal: controller.signal,
          redirect: 'manual',
        };
        if (bodyString !== '') {
          init.body = bodyString;
        }

        const response = await this.fetchImpl(url, init);

        if (
          response.type === 'opaqueredirect' ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => {});
          throw new PaymosError(
            `Paymos API returned unexpected HTTP redirect (${response.status || 'opaque'}); redirects are disabled.`,
          );
        }

        if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get('retry-after'),
            this.clock(),
          );
          await response.body?.cancel().catch(() => {});
          const backoff = this.baseDelayMs * 2 ** attempt;
          attempt += 1;
          retryDelayMs = Math.min(
            Math.max(backoff, retryAfter ?? 0),
            PAYMOS_MAX_RETRY_DELAY_MS,
          );
        } else {
          let rawText: string;
          try {
            rawText = await response.text();
          } catch (error) {
            throw new PaymosError(
              `Paymos request failed while reading response: ${
                error instanceof Error ? error.message : String(error)
              }`,
              { cause: error },
            );
          }

          if (!response.ok) {
            throw new PaymosApiError(response.status, rawText, response.headers);
          }

          if (rawText.trim() === '') {
            return {} as T;
          }

          try {
            return JSON.parse(rawText) as T;
          } catch (error) {
            throw new PaymosError('Paymos API returned invalid JSON.', { cause: error });
          }
        }
      } catch (error) {
        if (error instanceof PaymosError) {
          throw error;
        }
        if (attempt >= maxRetries || !IDEMPOTENT_METHODS.has(method)) {
          throw new PaymosError(
            `Paymos request failed: ${error instanceof Error ? error.message : String(error)}`,
            { cause: error },
          );
        }
        const backoff = this.baseDelayMs * 2 ** attempt;
        attempt += 1;
        retryDelayMs = Math.min(backoff, PAYMOS_MAX_RETRY_DELAY_MS);
      } finally {
        clearTimeout(timeoutHandle);
      }

      if (retryDelayMs !== undefined) {
        await this.sleep(retryDelayMs);
      }
    }
  }

  /**
   * Creates a Paymos invoice (`POST /v1/invoices`).
   * Fiat-priced invoices omit `network` automatically so the payer selects asset and network on checkout.
   */
  async createInvoice(input: CreateInvoiceInput): Promise<PaymosInvoice> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('createInvoice input is required.');
    }

    const projectId = requireNonEmptyString(input.project_id, 'project_id');
    const amount = validateDecimalAmount(input.amount, 'amount', { allowZero: false });
    const currency = requireNonEmptyString(input.currency, 'currency').toUpperCase();
    const externalOrderId = requireNonEmptyString(
      input.external_order_id,
      'external_order_id',
    );
    if (externalOrderId.length > 128) {
      throw new PaymosConfigurationError('external_order_id must be at most 128 characters.');
    }
    if (externalOrderId.startsWith('wgt_')) {
      throw new PaymosConfigurationError(
        'external_order_id cannot start with "wgt_" (reserved for Paymos widgets).',
      );
    }

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    // Fiat-priced invoices MUST omit `network`; only accepted crypto assets may lock a network.
    if (
      isAcceptedPaymosAsset(currency) &&
      typeof input.network === 'string' &&
      input.network.trim() !== ''
    ) {
      payload.network = input.network.trim().toUpperCase();
    }

    if (input.customer_fee_percent !== undefined) {
      if (
        typeof input.customer_fee_percent !== 'number' ||
        !Number.isFinite(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new PaymosConfigurationError(
          'customer_fee_percent must be a finite number between 0 and 100.',
        );
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (typeof input.client_id === 'string' && input.client_id.trim() !== '') {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError('products must contain between 1 and 50 items.');
        }
        payload.products = input.products.map(normalizeProduct);
      } else {
        throw new PaymosConfigurationError(
          'products must be an array of 1 to 50 items, null, or undefined.',
        );
      }
    }

    return this.request<PaymosInvoice>({
      method: 'POST',
      path: '/v1/invoices',
      body: payload,
    });
  }

  /**
   * Lists Paymos invoices (`GET /v1/invoices`) with canonical sorted RFC 3986 query parameters.
   */
  async listInvoices(filters: ListInvoicesInput = {}): Promise<PaymosInvoiceListResponse> {
    const query: QueryParams = {};
    if (typeof filters.project_id === 'string' && filters.project_id.trim() !== '') {
      query.project_id = filters.project_id.trim();
    }
    if (Array.isArray(filters.status)) {
      const cleaned = filters.status.map((s) => s.trim()).filter((s) => s !== '');
      if (cleaned.length > 0) {
        query.status = cleaned;
      }
    } else if (typeof filters.status === 'string' && filters.status.trim() !== '') {
      query.status = filters.status.trim();
    }
    if (
      typeof filters.external_order_id === 'string' &&
      filters.external_order_id.trim() !== ''
    ) {
      query.external_order_id = filters.external_order_id.trim();
    }
    if (typeof filters.created_from === 'number' && Number.isFinite(filters.created_from)) {
      query.created_from = Math.floor(filters.created_from);
    }
    if (typeof filters.created_to === 'number' && Number.isFinite(filters.created_to)) {
      query.created_to = Math.floor(filters.created_to);
    }
    if (typeof filters.limit === 'number' && Number.isFinite(filters.limit)) {
      query.limit = Math.floor(filters.limit);
    }
    if (typeof filters.cursor === 'string' && filters.cursor.trim() !== '') {
      query.cursor = filters.cursor.trim();
    }

    return this.request<PaymosInvoiceListResponse>({
      method: 'GET',
      path: '/v1/invoices',
      query,
    });
  }

  /**
   * Fetches a single Paymos invoice by ID (`GET /v1/invoices/{id}`).
   */
  async getInvoice(invoiceId: string): Promise<PaymosInvoice> {
    const id = requireResourceId(invoiceId, 'invoice_id');
    return this.request<PaymosInvoice>({
      method: 'GET',
      path: `/v1/invoices/${encodePathSegment(id)}`,
    });
  }

  /**
   * Cancels a Paymos invoice (`POST /v1/invoices/{id}/cancel`).
   * Requires a non-empty `reason` between 1 and 500 UTF-16 code units.
   */
  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoice> {
    const id = requireResourceId(invoiceId, 'invoice_id');
    if (
      typeof reason !== 'string' ||
      reason.trim().length === 0 ||
      reason.length > 500
    ) {
      throw new PaymosConfigurationError(
        'Cancellation reason is required and must be 1 to 500 UTF-16 code units.',
      );
    }

    return this.request<PaymosInvoice>({
      method: 'POST',
      path: `/v1/invoices/${encodePathSegment(id)}/cancel`,
      body: { reason: reason.trim() },
    });
  }

  /**
   * Creates a server-calculated invoice refund (`POST /v1/refunds`).
   * Requires `invoice_id`, `mode` (`full` or `overpayment`), and `external_order_id` (1–200 UTF-16 code units).
   */
  async createRefund(input: CreateRefundInput): Promise<PaymosRefund> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('createRefund input is required.');
    }

    const invoiceId = requireNonEmptyString(input.invoice_id, 'invoice_id');
    const mode = typeof input.mode === 'string' ? input.mode.trim() : '';
    if (!REFUND_MODE_SET.has(mode)) {
      throw new PaymosConfigurationError(
        'Refund mode must be either "full" or "overpayment".',
      );
    }

    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new PaymosConfigurationError(
        'Refund external_order_id is required and must be 1 to 200 UTF-16 code units.',
      );
    }

    return this.request<PaymosRefund>({
      method: 'POST',
      path: '/v1/refunds',
      body: {
        invoice_id: invoiceId,
        mode: mode as PaymosRefundMode,
        external_order_id: input.external_order_id.trim(),
      },
    });
  }
}
