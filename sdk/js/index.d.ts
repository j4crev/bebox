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
  /** Exact unmodified raw request bytes (for webhook HMAC verification and binary uploads). */
  readonly rawBody: Uint8Array;
  /** Exact unmodified raw request body decoded as UTF-8 text. */
  rawBodyText(): string;
  /** Parses `multipart/form-data` (binary-safe file uploads) or `application/x-www-form-urlencoded`. */
  formData(): MultipartFormData;
  readonly raw_body_base64?: string;
  readonly auth: Record<string, any> | null;
  readonly context: Record<string, any>;
}

export interface HandlerResponse<TJson = any> {
  status?: number;
  headers?: Record<string, string>;
  json?: TJson;
  text?: string;
  /** Raw binary response body (images, PDFs, protobuf, downloads). */
  bytes?: Uint8Array | ArrayBuffer;
  body_base64?: string;
}

export interface OutboundResponse<TBody = any> {
  status: number;
  headers: Record<string, string>;
  body: TBody;
  /** Present when the upstream response returned binary bytes. */
  readonly bytes?: Uint8Array;
  body_base64?: string;
}

export interface StateCallResult<TReply = any> {
  outcome:
    | "done"
    | "rejected"
    | "key_expired"
    | "key_too_new"
    | "id_conflict"
    | "too_large"
    | "too_many_rows"
    | "too_many_ids"
    | "disk_full"
    | "unknown";
  reply?: TReply;
}

export interface StateListOptions {
  after?: JsonValue | null;
  limit?: number;
}

export interface UploadedFile {
  readonly name: string;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly bytes: Uint8Array;
  text(): string;
  base64(): string;
}

export interface MultipartFormData {
  readonly fields: Record<string, string>;
  readonly files: UploadedFile[];
  get(name: string): string | UploadedFile | null;
  getAll(name: string): Array<string | UploadedFile>;
  getFile(name: string): UploadedFile | null;
  entries(): Array<[string, string | UploadedFile]>;
}

export interface BlobPutResult {
  bucket: string;
  key: string;
  size: number;
  contentType?: string;
  content_type?: string;
  branch?: string;
}

export interface BlobObject {
  readonly bucket: string;
  readonly key: string;
  readonly size: number;
  readonly contentType: string;
  readonly content_type: string;
  readonly body_base64: string;
  readonly bytes: Uint8Array;
  text(): string;
  json<T = any>(): T;
}

export interface BlobHeadResult {
  exists: boolean;
  size: number;
  contentType?: string;
  content_type?: string;
}

export interface PresignedUrl {
  url: string;
  method: string;
  bucket: string;
  key: string;
  expires_in_secs: number;
}

export interface BlobsClient {
  put(
    bucket: string,
    key: string,
    data: Uint8Array | ArrayBuffer | string,
    opts?: { contentType?: string } | string,
  ): BlobPutResult;
  get(bucket: string, key: string): BlobObject | null;
  head(bucket: string, key: string): BlobHeadResult;
  delete(bucket: string, key: string): boolean;
  list(bucket: string, prefix?: string): string[];
  presign(bucket: string, method: "GET" | "PUT" | "HEAD" | "DELETE", key: string, expiresInSecs?: number): PresignedUrl;
  presignGet(bucket: string, key: string, expiresInSecs?: number): PresignedUrl;
  presignPut(bucket: string, key: string, expiresInSecs?: number): PresignedUrl;
}

export interface WsClient {
  /** Sends a text, JSON, or binary frame to the current WebSocket connection. */
  send(data: string | JsonValue | Uint8Array | ArrayBuffer): boolean;
  /** Sends a text, JSON, or binary frame to a specific connection ID (works from HTTP/job handlers too). */
  sendTo(connId: string, data: string | JsonValue | Uint8Array | ArrayBuffer): boolean;
  /** Broadcasts a frame to all connections in `room` (works from both WS and HTTP/job handlers). */
  broadcast(
    room: string,
    data: string | JsonValue | Uint8Array | ArrayBuffer,
    opts?: { excludeSelf?: boolean },
  ): number;
  /** Subscribes the current WebSocket connection to `room`. */
  join(room: string): boolean;
  /** Unsubscribes the current WebSocket connection from `room`. */
  leave(room: string): boolean;
  /** Gracefully closes the current WebSocket connection with RFC 6455 close code + reason. */
  close(code?: number, reason?: string): boolean;
}

export interface StateClient {
  /** Point read of a row by primary key (automatically tracked in the request ReadSet). */
  get<TRow = Record<string, any>>(table: string, key: JsonValue): TRow | null;
  /** Paginated table scan (automatically tracked as a table scan dependency). */
  list<TRow = Record<string, any>>(
    table: string,
    opts?: StateListOptions,
  ): { rows: Array<{ key: JsonValue; row: TRow }>; next_cursor: JsonValue | null };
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
  body?: JsonValue | Uint8Array | ArrayBuffer;
  /** Raw UTF-8 body sent verbatim without JSON encoding (e.g. form-urlencoded, XML, plain text). */
  bodyText?: string;
  /** Raw binary body sent verbatim without JSON encoding. */
  bytes?: Uint8Array | ArrayBuffer;
}

export interface FetchBatchItem extends FetchOptions {
  service: string;
  method: string;
  path: string;
}

export interface OutboundStreamHandle extends Iterable<Uint8Array> {
  readonly status: number;
  readonly headers: Record<string, string>;
  read(maxBytes?: number): Uint8Array | null;
  readText(maxBytes?: number): string | null;
  close(): void;
}

export interface ResponseStreamClient {
  /** Begins a live HTTP response stream with status and headers. */
  start(status?: number, headers?: Record<string, string>): boolean;
  /** Begins a `text/event-stream` SSE response stream. */
  sse(headers?: Record<string, string>): boolean;
  /** Writes a UTF-8 string or raw binary chunk to the active response stream. */
  write(chunk: string | Uint8Array | ArrayBuffer): boolean;
  /** Formats and writes one SSE event (`event:` + `data:`) to the active stream. */
  event(eventName: string | null, data: string | JsonValue): boolean;
  /** Closes the response stream cleanly. */
  close(): boolean;
}

export interface SqlQueryResult<TRow = Record<string, any>> {
  columns: string[];
  rows: TRow[];
  rows_affected: number;
  plan: string;
}

export interface EnqueueOptions {
  /** Delay before first execution in ms or duration string (e.g. `5000`, `"30s"`, `"5m"`). */
  delayMs?: number | string;
  delay?: number | string;
  /** Optional idempotency/deduplication key scoped to the target queue. */
  dedupeKey?: string;
}

export interface EnqueueResult {
  id: string;
  queue: string;
  run_at_ms: number;
  deduplicated?: boolean;
  staged?: boolean;
}

export interface JobRecord<TPayload = any, TResult = any> {
  id: string;
  queue: string;
  status: "pending" | "running" | "done" | "dead" | "cancelled";
  payload: TPayload;
  run_at_ms: number;
  attempts: number;
  max_retries: number;
  cartridge_version: number;
  created_at_ms: number;
  updated_at_ms: number;
  last_error: string | null;
  result: TResult | null;
}

export interface JobsClient {
  enqueue(queue: string, payload?: JsonValue, opts?: EnqueueOptions): EnqueueResult;
  get<TPayload = any, TResult = any>(id: string): JobRecord<TPayload, TResult> | null;
  cancel(id: string): boolean;
}

export interface WorkflowStartOptions {
  /** Optional deterministic run ID (idempotent: re-starting an existing ID returns it). */
  id?: string;
}

export interface WorkflowStartResult {
  id: string;
  name: string;
  created: boolean;
  cartridge_version: number;
}

export interface WorkflowRecord<TInput = any, TOutput = any> {
  id: string;
  name: string;
  status: "running" | "sleeping" | "waiting_event" | "completed" | "failed" | "cancelled";
  input: TInput;
  wake_at_ms: number;
  waiting_event: string | null;
  attempts: number;
  max_retries: number;
  cartridge_version: number;
  created_at_ms: number;
  updated_at_ms: number;
  output: TOutput | null;
  last_error: string | null;
}

export interface WorkflowsClient {
  start(name: string, input?: JsonValue, opts?: WorkflowStartOptions): WorkflowStartResult;
  get<TInput = any, TOutput = any>(id: string): WorkflowRecord<TInput, TOutput> | null;
  signal(id: string, event: string, payload?: JsonValue): { delivered: boolean; workflow_exists: boolean };
  cancel(id: string): boolean;
}

export interface WaitEventOptions {
  timeoutMs?: number | string;
  timeout?: number | string;
}

export interface WaitEventResult<TPayload = any> {
  received: boolean;
  timedOut: boolean;
  payload: TPayload | null;
}

export interface WorkflowRunContext {
  /** Durably suspends this workflow until `duration` (ms or `"30s"`/`"5m"`/`"1h"`) elapses. */
  sleep(step: string, duration: number | string): { slept: boolean; wake_at_ms?: number };
  /** Durably suspends until `ctx.workflows.signal(id, event, payload)` arrives or `timeout` elapses. */
  waitEvent<TPayload = any>(event: string, opts?: WaitEventOptions): WaitEventResult<TPayload>;
}

export interface SqlTx {
  query<TRow = Record<string, any>>(sql: string, params?: JsonValue[]): SqlQueryResult<TRow>;
  exec(sql: string, params?: JsonValue[]): SqlQueryResult;
  /** Atomic transactional outbox: enqueues a `[[job]]` only if this SQL transaction commits. */
  enqueue(queue: string, payload?: JsonValue, opts?: EnqueueOptions): EnqueueResult;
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
  /** Semantic version of the running `bebox` runtime binary (e.g. `"0.3.0"`). */
  readonly version: string;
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
  /** First-class `[blobs.<name>]` object storage client (LocalFs / S3 / R2 / CoW branch overlay). */
  readonly blobs: BlobsClient;
  /** Native WebSocket room pub/sub & direct messaging client (`[[ws]]`). */
  readonly ws: WsClient;
  /** Durable background job queue client (`[[job]]`). */
  readonly jobs: JobsClient;
  /** Durable multi-step workflow control client (`[[workflow]]`). */
  readonly workflows: WorkflowsClient;
  /** In-workflow suspension primitives (`sleep`, `waitEvent`) for `[[workflow]]` handlers. */
  readonly workflow: WorkflowRunContext;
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
  /** Executes multiple declared `[outbound.<service>]` calls concurrently. */
  fetchAll<TBody = any>(requests: FetchBatchItem[]): OutboundResponse<TBody>[];
  /** Opens a streaming `[outbound.<service>]` response (chunk-by-chunk pull or callback). */
  fetchStream(
    service: string,
    method: string,
    path: string,
    opts?: FetchOptions,
  ): OutboundStreamHandle;
  fetchStream(
    service: string,
    method: string,
    path: string,
    opts: FetchOptions | undefined,
    onChunk: (chunk: Uint8Array, text: string) => void,
  ): { status: number; headers: Record<string, string> };
  /** Live HTTP / SSE response streaming sink for handlers. */
  readonly stream: ResponseStreamClient;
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
) =>
  | HandlerResponse
  | JsonValue
  | void
  | Promise<HandlerResponse | JsonValue | void>;

export function defineHandler<
  TBody = Record<string, any>,
  TParams = Record<string, any>,
  TQuery = Record<string, any>,
>(
  fn: BeboxHandler<TBody, TParams, TQuery>,
): BeboxHandler<TBody, TParams, TQuery>;
