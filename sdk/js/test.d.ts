/**
 * @bebox/test — Deterministic whole-backend simulation test runner (`bebox test`).
 *
 * Drives the full in-process `bebox` stack (`unsworn-core`, embedded `[state]`/`[sql]`,
 * `SystemDb`, `ReadSetCache`, jobs, crons, workflows, and mocked `[outbound.*]`)
 * under a controllable virtual clock and single deterministic seed with zero Docker.
 */

export interface SimCreateOptions {
  /** Deterministic PRNG & disk seed (defaults to CLI `--seed`, usually 42). */
  seed?: number;
  /** Optional config file relative to project root (defaults to `bebox.toml`). */
  config?: string;
}

export interface SimFetchOptions {
  headers?: Record<string, string>;
  json?: any;
  text?: string;
  bytes?: Uint8Array | ArrayBuffer;
}

export interface SimResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly steps: string[];
  json<T = any>(): T;
  text(): string;
  bytes(): Uint8Array;
}

export interface SimMockRule {
  service: string;
  method?: string;
  path?: string;
  status?: number;
  headers?: Record<string, string>;
  body?: any;
  bodyText?: string;
  bytes?: Uint8Array | ArrayBuffer;
}

export interface SimOutboundCall {
  service: string;
  url: string;
  method: string;
  path: string;
  injected_headers: Record<string, string>;
  body: any;
}

export interface SchedulerTickReport {
  outbox_drained: number;
  crons_fired: number;
  jobs_completed: number;
  jobs_failed: number;
  workflows_completed: number;
  workflows_suspended: number;
  workflows_failed: number;
}

export interface SimCacheStats {
  hits: number;
  misses: number;
  entries: number;
  invalidations: number;
}

export interface SimHandle {
  /** Sends an HTTP request through the full `bebox` router, policies, and handlers. */
  fetch(method: string, path: string, opts?: SimFetchOptions): SimResponse;
  /** Convenience GET request. */
  get(path: string, opts?: SimFetchOptions): SimResponse;
  /** Convenience POST request. */
  post(path: string, opts?: SimFetchOptions): SimResponse;
  /** Convenience PUT request. */
  put(path: string, opts?: SimFetchOptions): SimResponse;
  /** Convenience PATCH request. */
  patch(path: string, opts?: SimFetchOptions): SimResponse;
  /** Convenience DELETE request. */
  delete(path: string, opts?: SimFetchOptions): SimResponse;
  /** Advances the virtual clock by milliseconds or duration string (`"500ms"`, `"10s"`, `"5m"`, `"1h"`, `"1d"`). */
  advance(duration: number | string): number;
  /** Returns the current virtual clock timestamp in milliseconds. */
  nowMs(): number;
  /** Executes one deterministic scheduler tick (outbox, crons, jobs, workflows). */
  tick(): SchedulerTickReport;
  /** Repeatedly ticks the scheduler until all immediately-due work settles. */
  drainScheduler(): SchedulerTickReport;
  /** Advances the virtual clock and drains all newly-due scheduled work. */
  advanceAndDrain(duration: number | string): SchedulerTickReport;
  /** Registers a deterministic mock response for an `[outbound.<service>]` call. */
  mockOutbound(rule: SimMockRule): void;
  /** Returns all recorded outbound HTTP calls made so far. */
  outboundCalls(): SimOutboundCall[];
  /** Drops and restarts the entire `bebox` engine against the exact same simulated disks. */
  restart(): void;
  /** Returns live `ReadSetCache` hit/miss/entry/invalidation counters. */
  cacheStats(): SimCacheStats;
  /** Releases this simulation instance explicitly. */
  close(): void;
}

export interface ExpectMatchers<T> {
  readonly not: ExpectMatchers<T>;
  toBe(expected: T): void;
  toEqual(expected: any): void;
  toContain(item: any): void;
  toMatch(pattern: string | RegExp): void;
  toBeTruthy(): void;
  toBeFalsy(): void;
  toBeNull(): void;
  toBeUndefined(): void;
  toBeDefined(): void;
  toBeGreaterThan(n: number): void;
  toBeGreaterThanOrEqual(n: number): void;
  toBeLessThan(n: number): void;
  toBeLessThanOrEqual(n: number): void;
  toHaveLength(n: number): void;
  toThrow(expectedMessage?: string | RegExp): void;
}

export declare function describe(name: string, fn: () => void): void;
export declare function test(name: string, fn: () => void | Promise<void>): void;
export declare const it: typeof test;
export declare function expect<T>(actual: T): ExpectMatchers<T>;
export declare function createSim(opts?: SimCreateOptions): SimHandle;
