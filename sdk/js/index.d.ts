/**
 * @bebox/sdk — TypeScript definitions for in-process bebox Tier 1B handlers.
 *
 * Handlers run directly inside bebox's embedded QuickJS-NG engine (with zero
 * Node/Bun runtime required) and interact with embedded dimedb, declared
 * outbound services, cross-language functions, and durable journals via `ctx`.
 */

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface HandlerRequest<
  TBody = Record<string, any>,
  TParams = Record<string, any>,
  TQuery = Record<string, any>,
> {
  readonly request_id: string;
  readonly method: string;
  readonly path: string;
  readonly params: TParams;
  readonly query: TQuery;
  readonly headers: Record<string, string>;
  readonly body: TBody;
  readonly auth: Record<string, any> | null;
  readonly context: Record<string, any>;
}

export interface HandlerResponse<TJson = any> {
  status?: number;
  headers?: Record<string, string>;
  json?: TJson;
  text?: string;
}

export interface OutboundResponse<TBody = any> {
  status: number;
  headers: Record<string, string>;
  body: TBody;
}

export interface StateCallResult<TReply = any> {
  outcome: "done" | "rejected" | "key_expired" | "key_too_new" | "disk_full";
  reply?: TReply;
}

export interface StateListOptions {
  after?: JsonValue | null;
  limit?: number;
}

export interface StateClient {
  /** Point read of a row by primary key (automatically tracked in the request ReadSet). */
  get<TRow = Record<string, any>>(table: string, key: JsonValue): TRow | null;
  /** Paginated table scan (automatically tracked as a table scan dependency). */
  list<TRow = Record<string, any>>(
    table: string,
    opts?: StateListOptions,
  ): { rows: Array<{ key: JsonValue; row: TRow }> };
  /** Secondary index lookup. */
  find<TRow = Record<string, any>>(
    table: string,
    index: string,
    value: JsonValue,
    limit?: number,
  ): { rows: Array<{ key: JsonValue; row: TRow }> };
  /** Executes an at-most-once transactional command in embedded `[state]` (`dimedb`). */
  call<TReply = any>(
    command: string,
    requestId: string | number,
    args?: Record<string, any>,
  ): StateCallResult<TReply>;
  /** Checks what became of a previous request_id. */
  lookup(requestId: string | number): Record<string, any>;
}

export interface FetchOptions {
  headers?: Record<string, string>;
  body?: JsonValue;
}

export interface SqlQueryResult<TRow = Record<string, any>> {
  columns: string[];
  rows: TRow[];
  rows_affected: number;
  plan: string;
}

export interface SqlTx {
  query<TRow = Record<string, any>>(sql: string, params?: JsonValue[]): SqlQueryResult<TRow>;
  exec(sql: string, params?: JsonValue[]): SqlQueryResult;
}

export interface SqlClient {
  /** Executes a SQL query against embedded `[sql]` (`rodedb`), automatically recording surgical ReadSet ranges. */
  query<TRow = Record<string, any>>(sql: string, params?: JsonValue[]): SqlQueryResult<TRow>;
  /** Executes a SQL DML statement (INSERT / UPDATE / DELETE) in an auto-retrying SSI transaction. */
  exec(sql: string, params?: JsonValue[]): SqlQueryResult;
  /** Runs a multi-statement interactive SSI transaction (or write-capable CoW shadow overlay). */
  tx<T>(fn: (tx: SqlTx) => T): T;
}

export interface MultiCommitResult<TReply = any, TRow = Record<string, any>> {
  committed: boolean;
  raft_index: number;
  state: StateCallResult<TReply>;
  sql: SqlQueryResult<TRow> | null;
}

export interface BeboxContext {
  readonly requestId: string;
  readonly auth: Record<string, any> | null;
  /** Deterministic host wall clock (milliseconds since Unix epoch). */
  nowMs(): number;
  /** Deterministic host PRNG u64. */
  rand(): number;
  /** Structured log captured by bebox and bebox-sim. */
  log(level: "debug" | "info" | "warn" | "error", message: string): void;
  /** Embedded `[state]` (`dimedb`) transactional state machine client. */
  readonly state: StateClient;
  /** Embedded `[sql]` (`rodedb`) relational + JSONB + FTS + vector SQL client. */
  readonly sql: SqlClient;
  /** Single-Cluster Mode atomic commit across BOTH `[state]` (`dimedb`) and `[sql]` (`rodedb`) in one Raft entry. */
  multiCommit<TReply = any, TRow = Record<string, any>>(
    stateCommand: string,
    requestId: string | number,
    stateArgs: Record<string, any>,
    sql: string,
    sqlParams?: JsonValue[],
  ): MultiCommitResult<TReply, TRow>;
  /** Calls a declared `[outbound.<service>]` endpoint; host injects credentials. */
  fetch<TBody = any>(
    service: string,
    method: string,
    path: string,
    opts?: FetchOptions,
  ): OutboundResponse<TBody>;
  /** Calls a declared `[[function]]` in-process (any language, zero IPC). */
  call<TResult = any>(name: string, args?: Record<string, any>): TResult;
  /**
   * Durable execution step backed by SystemDb WAL.
   * On retry after a crash, returns the journaled value without re-executing `fn`.
   */
  journal<T>(step: string, fn: () => T): T;
}

export type BeboxHandler<
  TBody = Record<string, any>,
  TParams = Record<string, any>,
  TQuery = Record<string, any>,
> = (
  req: HandlerRequest<TBody, TParams, TQuery>,
  ctx: BeboxContext,
) => HandlerResponse | JsonValue | void;

export function defineHandler<
  TBody = Record<string, any>,
  TParams = Record<string, any>,
  TQuery = Record<string, any>,
>(
  fn: BeboxHandler<TBody, TParams, TQuery>,
): BeboxHandler<TBody, TParams, TQuery>;
