// KBoot DDD Kernel — Deep Domain-Driven Design primitives for K.
//
// Provides compile-time typed DDD decorators (@BoundedContext, @Aggregate,
// @Entity, @ValueObject, @DomainEventMeta, @CommandHandler, @QueryHandler,
// @EventListener, @Policy, @Invariant), value objects, optimistic-concurrency
// aggregate metadata, domain event envelopes, transactional outbox records,
// composable specifications, CQRS dispatch helpers, and Unit of Work tracking.

namespace kboot_ddd;

import std;
import os;
import ffi;
import json;

// ---------------------------------------------------------------------------
// Compile-time Typed DDD Metadata Decorators
// ---------------------------------------------------------------------------

decorator BoundedContext(name: const u8[:], version: const u8[:]) on struct;
decorator Aggregate(name: const u8[:], context: const u8[:]) on struct;
decorator Entity(name: const u8[:]) on struct;
decorator ValueObject(name: const u8[:]) on struct;
decorator DomainEventMeta(name: const u8[:], version: i64) on struct;
decorator Command(name: const u8[:]) on struct;
decorator Query(name: const u8[:]) on struct;

// Async-First CQRS & Domain Event Decorators (`on async fn`)
decorator CommandHandler(command: const u8[:]) on async fn;
decorator QueryHandler(query: const u8[:]) on async fn;
decorator EventListener(event_name: const u8[:]) on async fn;

// Explicit synchronous escape hatches (`*Sync`, `on fn`)
decorator CommandHandlerSync(command: const u8[:]) on fn;
decorator QueryHandlerSync(query: const u8[:]) on fn;
decorator EventListenerSync(event_name: const u8[:]) on fn;

decorator Policy(resource: const u8[:], action: const u8[:]) on fn;
decorator Invariant(rule: const u8[:]) on fn;

// ---------------------------------------------------------------------------
// Bounded Copy & Hex / UUID v4 Utilities
// ---------------------------------------------------------------------------

checkfree fn clip(s: const u8[:], cap: i64) -> const u8[:] {
    guard cap > 0 else { return s[..0]; }
    guard s.len > cap else { return s; }
    var end = cap;
    while end > 0 && (s[end] & 0xC0) == 0x80 { end -= 1; }
    return s[..end];
}

fn now_ms() -> i64 {
    return time_ns() / 1000000;
}

fn now_sec() -> i64 {
    return time_ns() / 1000000000;
}

// Generate an RFC 4122 v4 UUID using OS CSPRNG (random_bytes).
fn uuid_v4(out: u8[>..]&) {
    var raw: u8[16] = [0; 16];
    if !random_bytes(raw[..]) {
        // Fallback seeded from OS entropy + monotonic clock if getentropy unavailable
        let s1 = random_seed() ^ (clock_ns() as! u64);
        let s2 = random_seed() ^ (time_ns() as! u64);
        for i in 8 {
            raw[i] = ((s1 >> ((i * 8) as u64)) & 0xFF) as! u8;
            raw[8 + i] = ((s2 >> ((i * 8) as u64)) & 0xFF) as! u8;
        }
    }
    raw[6] = (raw[6] & 0x0F) | 0x40; // version 4
    raw[8] = (raw[8] & 0x3F) | 0x80; // RFC 4122 variant
    let hex = "0123456789abcdef";
    for i in 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push('-');
        }
        out.push(hex[(raw[i] >> 4) as i64]);
        out.push(hex[(raw[i] & 0x0F) as i64]);
    }
}

fn new_id_str(prefix: const u8[:], out: u8[>..]&) {
    if prefix.len > 0 {
        out.append(prefix);
        out.push('_');
    }
    uuid_v4(out);
}

// Thread-safe CSPRNG-seeded splitmix64 trace ID generator for hot-path request tracing.
// Seeds once via atomic CAS from OS CSPRNG (`random_bytes`), then advances via atomic counter
// without per-request kernel getentropy() syscalls. Security tokens/UUIDs still use `uuid_v4`.
var g_fast_rng_mem: u8[32] = [0; 32];

fn fast_rng_slot(idx: u64) -> u64 {
    let base = (ffi::slice_ptr(g_fast_rng_mem[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
    return base + idx * 8;
}

fn fast_rng_seed() {
    let seed_p = fast_rng_slot(1);
    if ffi::atomic_load_i64(seed_p) != 0 { return; }
    var raw: u8[8] = [0; 8];
    let _ = random_bytes(raw[..]);
    var a: u64 = 0;
    for i in 8 {
        a = (a << 8) | raw[i];
    }
    var s = a ^ (clock_ns() as! u64) ^ (time_ns() as! u64) ^ 0x9e3779b97f4a7c15;
    if s == 0 { s = 0x243f6a8885a308d3; }
    let _ = ffi::atomic_cas_i64(seed_p, 0, s as! i64);
}

fn fast_rng_next() -> u64 {
    let seed_p = fast_rng_slot(1);
    var seed = ffi::atomic_load_i64(seed_p) as! u64;
    if seed == 0 {
        fast_rng_seed();
        seed = ffi::atomic_load_i64(seed_p) as! u64;
    }
    let seq = (ffi::atomic_add_i64(fast_rng_slot(0), 1) as! u64) + 1;
    var z = (seq * 0x9e3779b97f4a7c15) ^ seed;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn fast_trace_id(prefix: const u8[:], out: u8[>..]&) {
    if prefix.len > 0 {
        out.append(prefix);
        out.push('_');
    }
    let v = fast_rng_next();
    let hex = "0123456789abcdef";
    var sh: u64 = 60;
    for _ in 16 {
        out.push(hex[((v >> sh) & 0x0F) as i64]);
        if sh >= 4 { sh -= 4; }
    }
}

// Zero-allocation trace ID directly into a fixed u8[..63] value (for HTTP hot path).
fn fast_trace_id_trc() -> u8[..63] {
    let v = fast_rng_next();
    let hex = "0123456789abcdef";
    var buf: u8[20] = ['t', 'r', 'c', '_', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var sh: u64 = 60;
    for i in 16 {
        buf[4 + i] = hex[((v >> sh) & 0x0F) as i64];
        if sh >= 4 { sh -= 4; }
    }
    return buf[..];
}

// ---------------------------------------------------------------------------
// Domain Errors (Mapped cleanly to HTTP & Problem Details)
// ---------------------------------------------------------------------------

enum ErrorKind {
    None,
    Validation,
    NotFound,
    Unauthorized,
    Forbidden,
    Conflict,
    InvariantViolation,
    Concurrency,
    RateLimited,
    Infrastructure,
}

struct DomainError {
    kind: ErrorKind = ErrorKind.None,
    code: u8[..63] = "",
    message: u8[..255] = "",
    field: u8[..63] = "",
}

fn ok_err() -> DomainError {
    return DomainError { .. };
}

fn is_err(e: DomainError) -> bool {
    return match e.kind {
        None => false,
        _ => true,
    };
}

fn err_validation(field: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Validation,
        code: "validation_error",
        message: clip(msg, 255),
        field: clip(field, 63),
    };
}

fn err_not_found(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.NotFound,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_unauthorized(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Unauthorized,
        code: "unauthorized",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_forbidden(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Forbidden,
        code: "forbidden",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_conflict(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Conflict,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_invariant(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.InvariantViolation,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_concurrency(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Concurrency,
        code: "optimistic_lock_conflict",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_rate_limited(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.RateLimited,
        code: "rate_limited",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_infra(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Infrastructure,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

checkfree fn error_http_status(e: DomainError) -> i32 {
    return match e.kind {
        None => 200,
        Validation => 422,
        NotFound => 404,
        Unauthorized => 401,
        Forbidden => 403,
        Conflict => 409,
        InvariantViolation => 422,
        Concurrency => 409,
        RateLimited => 429,
        Infrastructure => 500,
    };
}

fn format_error_json(e: DomainError, out: u8[>..]&) {
    out.append("{\"error\":");
    json::format_string(out, e.code[..]);
    out.append(",\"message\":");
    json::format_string(out, e.message[..]);
    if e.field.len > 0 {
        out.append(",\"field\":");
        json::format_string(out, e.field[..]);
    }
    out.append(",\"status\":");
    json::format_int(out, error_http_status(e));
    out.push('}');
}

// ---------------------------------------------------------------------------
// Core Value Objects
// ---------------------------------------------------------------------------

@ValueObject("EntityId")
struct EntityId {
    raw: u8[..63] = "",
}

fn entity_id_new(prefix: const u8[:]) -> EntityId {
    // Cap prefix at 26 bytes so the full 36-byte UUIDv4 entropy is never truncated by u8[..63]
    let p = clip(prefix, 26);
    var buf: u8[>..] = [];
    new_id_str(p, buf);
    return EntityId { raw: clip(buf[..], 63) };
}

fn has_ctl_byte(s: const u8[:]) -> bool {
    for c in s { if c <= 31 || c == 127 { return true; } }
    return false;
}

fn entity_id_from(raw: const u8[:]) -> EntityId, bool {
    if has_ctl_byte(raw) { return EntityId { .. }, false; }
    let trimmed = trim(raw);
    if trimmed.len == 0 || trimmed.len > 63 {
        return EntityId { .. }, false;
    }
    for c in trimmed {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ':';
        if !ok { return EntityId { .. }, false; }
    }
    return EntityId { raw: trimmed }, true;
}

fn entity_id_eq(a: const EntityId&, b: const EntityId&) -> bool {
    return a.raw[..] == b.raw[..];
}

@ValueObject("Email")
struct Email {
    value: u8[..127] = "",
}

fn ascii_lower(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

fn email_parse(raw: const u8[:]) -> Email, bool {
    if has_ctl_byte(raw) { return Email { .. }, false; }
    let s = trim(raw);
    if s.len < 3 || s.len > 127 { return Email { .. }, false; }
    let at = find(s, "@");
    if at <= 0 || at > 64 || at >= s.len - 2 { return Email { .. }, false; }
    let local = s[..at];
    let domain = s[at + 1..];
    if local[0] == '.' || local[local.len - 1] == '.' || find(local, "..") >= 0 {
        return Email { .. }, false;
    }
    if domain[0] == '.' || domain[domain.len - 1] == '.' ||
       domain[0] == '-' || domain[domain.len - 1] == '-' ||
       find(domain, "@") >= 0 || find(domain, "..") >= 0 {
        return Email { .. }, false;
    }
    let dot = find(domain, ".");
    if dot <= 0 || dot >= domain.len - 1 { return Email { .. }, false; }
    var norm: u8[>..] = [];
    for c in local {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+' || c == '%';
        if !ok { return Email { .. }, false; }
        norm.push(ascii_lower(c));
    }
    norm.push('@');
    var label_len: i64 = 0;
    var label_has_alpha = false;
    for i in domain.len {
        let c = domain[i];
        if c == '.' {
            if label_len == 0 || domain[i - 1] == '-' { return Email { .. }, false; }
            label_len = 0;
            label_has_alpha = false;
            norm.push('.');
            continue;
        }
        let is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        let ok = is_alpha || (c >= '0' && c <= '9') || c == '-';
        if !ok || (label_len == 0 && c == '-') { return Email { .. }, false; }
        if is_alpha { label_has_alpha = true; }
        label_len += 1;
        if label_len > 63 { return Email { .. }, false; }
        norm.push(ascii_lower(c));
    }
    if label_len < 2 || !label_has_alpha { return Email { .. }, false; }
    return Email { value: clip(norm[..], 127) }, true;
}

@ValueObject("Slug")
struct Slug {
    value: u8[..63] = "",
}

fn slug_parse(raw: const u8[:]) -> Slug, bool {
    if has_ctl_byte(raw) { return Slug { .. }, false; }
    let s = trim(raw);
    if s.len < 2 || s.len > 63 { return Slug { .. }, false; }
    if s[0] == '-' || s[s.len - 1] == '-' { return Slug { .. }, false; }
    var norm: u8[>..] = [];
    var prev_dash = false;
    for c in s {
        let lc = ascii_lower(c);
        let ok = (lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') || lc == '-' || lc == '_';
        if !ok { return Slug { .. }, false; }
        if lc == '-' && prev_dash { return Slug { .. }, false; }
        prev_dash = lc == '-';
        norm.push(lc);
    }
    return Slug { value: clip(norm[..], 63) }, true;
}

@ValueObject("Money")
struct Money {
    amount_minor: i64 = 0,
    currency: u8[..7] = "USD",
}

fn money_new(amount_minor: i64, currency: const u8[:]) -> Money, bool {
    if currency.len != 3 { return Money { .. }, false; }
    for c in currency {
        if !(c >= 'A' && c <= 'Z') { return Money { .. }, false; }
    }
    return Money { amount_minor: amount_minor, currency: currency }, true;
}

let I64_MAX_VAL: i64 = 9223372036854775807;
let I64_MIN_VAL: i64 = -9223372036854775807 - 1;

fn money_add(a: const Money&, b: const Money&) -> Money, DomainError {
    if a.currency[..] != b.currency[..] {
        return Money { .. }, err_invariant("currency_mismatch", "cannot add money with different currencies");
    }
    if (b.amount_minor > 0 && a.amount_minor > I64_MAX_VAL - b.amount_minor) ||
       (b.amount_minor < 0 && a.amount_minor < I64_MIN_VAL - b.amount_minor) {
        return Money { .. }, err_invariant("money_overflow", "money addition overflowed i64 minor units");
    }
    return Money { amount_minor: a.amount_minor + b.amount_minor, currency: a.currency }, ok_err();
}

fn money_sub(a: const Money&, b: const Money&) -> Money, DomainError {
    if a.currency[..] != b.currency[..] {
        return Money { .. }, err_invariant("currency_mismatch", "cannot subtract money with different currencies");
    }
    if (b.amount_minor < 0 && a.amount_minor > I64_MAX_VAL + b.amount_minor) ||
       (b.amount_minor > 0 && a.amount_minor < I64_MIN_VAL + b.amount_minor) {
        return Money { .. }, err_invariant("money_overflow", "money subtraction overflowed i64 minor units");
    }
    return Money { amount_minor: a.amount_minor - b.amount_minor, currency: a.currency }, ok_err();
}

@ValueObject("TenantScope")
struct TenantScope {
    org_id: u8[..63] = "",
    workspace_id: u8[..63] = "",
    env: u8[..31] = "prod",
}

// ---------------------------------------------------------------------------
// Aggregate Root Metadata & Optimistic Concurrency Control
// ---------------------------------------------------------------------------

struct AggregateMeta {
    id: u8[..63] = "",
    version: i64 = 0,
    loaded_version: i64 = 0,
    created_at_ms: i64 = 0,
    updated_at_ms: i64 = 0,
    deleted_at_ms: i64 = 0,
}

fn aggregate_create(prefix: const u8[:]) -> AggregateMeta {
    let ts = now_ms();
    let eid = entity_id_new(prefix);
    return AggregateMeta {
        id: eid.raw,
        version: 1,
        loaded_version: 0,
        created_at_ms: ts,
        updated_at_ms: ts,
        deleted_at_ms: 0,
    };
}

fn aggregate_reconstitute(id: const u8[:], version: i64, created_at_ms: i64, updated_at_ms: i64, deleted_at_ms: i64) -> AggregateMeta {
    let v = if version < 0 { 0 } else { version };
    return AggregateMeta {
        id: clip(id, 63),
        version: v,
        loaded_version: v,
        created_at_ms: created_at_ms,
        updated_at_ms: updated_at_ms,
        deleted_at_ms: deleted_at_ms,
    };
}

fn aggregate_touch(meta: AggregateMeta&) {
    if meta.deleted_at_ms > 0 { return; }
    if meta.version < I64_MAX_VAL { meta.version += 1; }
    meta.updated_at_ms = now_ms();
}

fn aggregate_soft_delete(meta: AggregateMeta&) -> DomainError {
    if meta.deleted_at_ms > 0 {
        return err_invariant("already_deleted", "aggregate is already deleted");
    }
    if meta.version >= I64_MAX_VAL {
        return err_invariant("version_overflow", "aggregate version overflow");
    }
    let ts = now_ms();
    meta.deleted_at_ms = ts;
    meta.updated_at_ms = ts;
    meta.version += 1;
    return ok_err();
}

fn aggregate_check_optimistic(meta: const AggregateMeta&, persisted_version: i64) -> DomainError {
    if meta.loaded_version != persisted_version {
        return err_concurrency("aggregate was modified concurrently");
    }
    return ok_err();
}

// Advance loaded_version after a successful CAS persistence write.
fn aggregate_mark_persisted(meta: AggregateMeta&) {
    meta.loaded_version = meta.version;
}

fn aggregate_is_deleted(meta: const AggregateMeta&) -> bool {
    return meta.deleted_at_ms > 0;
}

// ---------------------------------------------------------------------------
// Domain Event Envelope & Transactional Outbox Collector
// ---------------------------------------------------------------------------

struct CorrelationContext {
    trace_id: u8[..63] = "",
    correlation_id: u8[..63] = "",
    causation_id: u8[..63] = "",
    actor_kind: u8[..31] = "system",
    actor_id: u8[..127] = "",
    workspace_id: u8[..63] = "",
}

fn correlation_new(actor_kind: const u8[:], actor_id: const u8[:], workspace_id: const u8[:]) -> CorrelationContext {
    let tid = entity_id_new("trc");
    let cid = entity_id_new("cor");
    return CorrelationContext {
        trace_id: tid.raw,
        correlation_id: cid.raw,
        causation_id: "",
        actor_kind: clip(actor_kind, 31),
        actor_id: clip(actor_id, 127),
        workspace_id: clip(workspace_id, 63),
    };
}

struct DomainEventRecord {
    event_id: u8[..63] = "",
    event_type: u8[..127] = "",
    aggregate_type: u8[..63] = "",
    aggregate_id: u8[..63] = "",
    aggregate_version: i64 = 0,
    correlation_id: u8[..63] = "",
    causation_id: u8[..63] = "",
    occurred_at_ms: i64 = 0,
    payload_offset: i64 = 0,
    payload_len: i64 = 0,
}

// Growable event collector & outbox staging area held by an Aggregate or UnitOfWork.
root struct EventCollector {
    records: DomainEventRecord[>..<] = [],
    payload_arena: u8[>..] = [],
}

fn collector_record(c: EventCollector&, event_type: const u8[:], agg_type: const u8[:],
                    meta: const AggregateMeta&, ctx: const CorrelationContext&,
                    payload_json: const u8[:]) -> u8[..63] {
    let eid = entity_id_new("evt");
    let off = c.payload_arena.len;
    c.payload_arena.append(payload_json);
    let rec = DomainEventRecord {
        event_id: eid.raw,
        event_type: clip(event_type, 127),
        aggregate_type: clip(agg_type, 63),
        aggregate_id: meta.id,
        aggregate_version: meta.version,
        correlation_id: ctx.correlation_id,
        causation_id: ctx.causation_id,
        occurred_at_ms: now_ms(),
        payload_offset: off,
        payload_len: payload_json.len,
    };
    c.records.push(rec);
    return eid.raw;
}

fn collector_payload(c: const EventCollector&, idx: i64) -> const u8[:] {
    let r = c.records[idx];
    return c.payload_arena[r.payload_offset..r.payload_offset + r.payload_len];
}

fn collector_clear(c: EventCollector&) {
    c.records.clear();
    c.payload_arena.clear();
}

fn is_valid_json_value(src: const u8[:]) -> bool {
    if src.len == 0 { return false; }
    var r = json::reader(src);
    json::skip(r);
    return json::finish(r);
}

fn format_domain_event_json(c: const EventCollector&, idx: i64, out: u8[>..]&) {
    let r = c.records[idx];
    let payload = collector_payload(c, idx);
    out.append("{\"event_id\":");
    json::format_string(out, r.event_id[..]);
    out.append(",\"event_type\":");
    json::format_string(out, r.event_type[..]);
    out.append(",\"aggregate_type\":");
    json::format_string(out, r.aggregate_type[..]);
    out.append(",\"aggregate_id\":");
    json::format_string(out, r.aggregate_id[..]);
    out.append(",\"aggregate_version\":");
    json::format_int(out, r.aggregate_version);
    out.append(",\"correlation_id\":");
    json::format_string(out, r.correlation_id[..]);
    out.append(",\"causation_id\":");
    json::format_string(out, r.causation_id[..]);
    out.append(",\"occurred_at_ms\":");
    json::format_int(out, r.occurred_at_ms);
    out.append(",\"payload\":");
    if payload.len > 0 && is_valid_json_value(payload) {
        out.append(payload);
    } else {
        out.append("{}");
    }
    out.push('}');
}

// ---------------------------------------------------------------------------
// Specification Pattern
// ---------------------------------------------------------------------------

struct SpecResult {
    satisfied: bool = true,
    reason: u8[..255] = "",
}

fn spec_ok() -> SpecResult {
    return SpecResult { satisfied: true, reason: "" };
}

fn spec_fail(reason: const u8[:]) -> SpecResult {
    return SpecResult { satisfied: false, reason: clip(reason, 255) };
}

fn spec_and(a: SpecResult, b: SpecResult) -> SpecResult {
    if !a.satisfied { return a; }
    if !b.satisfied { return b; }
    return spec_ok();
}

fn spec_or(a: SpecResult, b: SpecResult) -> SpecResult {
    if a.satisfied { return spec_ok(); }
    if b.satisfied { return spec_ok(); }
    return b;
}

fn spec_not(a: SpecResult, reason_if_satisfied: const u8[:]) -> SpecResult {
    if a.satisfied { return spec_fail(reason_if_satisfied); }
    return spec_ok();
}

// ---------------------------------------------------------------------------
// Unit of Work (Atomic Transaction + Outbox Staging State Machine)
// ---------------------------------------------------------------------------

enum UowState {
    Idle,
    Active,
    Committed,
    RolledBack,
    Failed,
}

root struct UnitOfWork {
    state: UowState = UowState.Idle,
    tx_id: u8[..63] = "",
    started_at_ms: i64 = 0,
    dirty_count: i64 = 0,
    outbox_records: DomainEventRecord[>..<] = [],
    outbox_arena: u8[>..] = [],
}

fn uow_outbox_payload(u: const UnitOfWork&, idx: i64) -> const u8[:] {
    let r = u.outbox_records[idx];
    return u.outbox_arena[r.payload_offset..r.payload_offset + r.payload_len];
}

fn uow_begin(u: UnitOfWork&) -> DomainError {
    let ok = match u.state { Idle => true, Committed => true, RolledBack => true, _ => false };
    if !ok {
        return err_invariant("uow_already_active", "unit of work is already active or failed");
    }
    let tid = entity_id_new("tx");
    u.state = UowState.Active;
    u.tx_id = tid.raw;
    u.started_at_ms = now_ms();
    u.dirty_count = 0;
    u.outbox_records.clear();
    u.outbox_arena.clear();
    return ok_err();
}

fn uow_mark_dirty(u: UnitOfWork&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot mutate outside an active unit of work");
    }
    u.dirty_count += 1;
    return ok_err();
}

fn uow_stage_events(u: UnitOfWork&, src: EventCollector&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot stage events outside an active unit of work");
    }
    for i in src.records.len {
        let r = src.records[i];
        let payload = collector_payload(src, i);
        let off = u.outbox_arena.len;
        u.outbox_arena.append(payload);
        var copy = r;
        copy.payload_offset = off;
        copy.payload_len = payload.len;
        u.outbox_records.push(copy);
    }
    collector_clear(src);
    return ok_err();
}

fn uow_commit(u: UnitOfWork&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot commit inactive unit of work");
    }
    u.state = UowState.Committed;
    return ok_err();
}

fn uow_rollback(u: UnitOfWork&) {
    let committed = match u.state { Committed => true, _ => false };
    if committed { return; }
    u.outbox_records.clear();
    u.outbox_arena.clear();
    u.dirty_count = 0;
    u.state = UowState.RolledBack;
}

// Dispatch staged domain events in order to an in-process listener block after commit.
// Callback signature: `{ record, payload_json => ... }`.
fn uow_dispatch_events<Listener>(u: const UnitOfWork&) -> i64 {
    let committed = match u.state { Committed => true, _ => false };
    if !committed { return 0; }
    for i in u.outbox_records.len {
        let rec = u.outbox_records[i];
        let payload = uow_outbox_payload(u, i);
        Listener(rec, payload);
    }
    return u.outbox_records.len;
}

// ---------------------------------------------------------------------------
// Compile-Time Async-First CQRS Command/Query Bus & Domain Event Bus
//
// Write side (Application Layer — `namespace kboot_commands`):
//   @Command("orders.create") struct CreateOrderCmd { ... }
//   @CommandHandler("orders.create")
//   async fn kboot_commands::execute(ctx: const AppCtx&, cmd: CreateOrderCmd) -> OrderView, DomainError
//
// Read side (Application Layer — `namespace kboot_queries`):
//   @Query("orders.get") struct GetOrderQuery { ... }
//   @QueryHandler("orders.get")
//   async fn kboot_queries::ask(ctx: const AppCtx&, q: GetOrderQuery) -> u8[>..], DomainError
//
// Domain Event subscribers (`namespace kboot_listeners`):
//   @EventListener("orders.created") // or "*"
//   async fn kboot_listeners::on_order(ctx: const Ctx&, rec: DomainEventRecord, payload_json: const u8[:])
// ---------------------------------------------------------------------------

// Zero-reflection compile-time CQRS Command Bus (monomorphized direct dispatch to `kboot_commands::execute`).
async fn dispatch_command<Out, Ctx, Cmd>(ctx: const Ctx&, cmd: Cmd) -> Out, DomainError {
    return await kboot_commands::execute(ctx, cmd);
}

// Zero-reflection compile-time CQRS Query Bus (monomorphized direct dispatch to `kboot_queries::ask`).
async fn dispatch_query<Out, Ctx, Q>(ctx: const Ctx&, q: Q) -> Out, DomainError {
    return await kboot_queries::ask(ctx, q);
}

// Synchronous CQRS escape hatches (`*Sync` -> `kboot_commands::execute_sync` / `kboot_queries::ask_sync`).
fn dispatch_command_sync<Out, Ctx, Cmd>(ctx: Ctx&, cmd: Cmd) -> Out, DomainError {
    return kboot_commands::execute_sync(ctx, cmd);
}

fn dispatch_query_sync<Out, Ctx, Q>(ctx: Ctx&, q: Q) -> Out, DomainError {
    return kboot_queries::ask_sync(ctx, q);
}

// Async-First Domain Event Bus (`@EventListener` in `namespace kboot_listeners`).
// Value-carried `rec` + bounded `payload_json` survive any `await` suspension cleanly!
async fn dispatch_domain_event<Ctx>(ctx: const Ctx&, rec: DomainEventRecord, payload_json: u8[..1023]) -> i64 {
    var handled: i64 = 0;
    const for <Name, Handler, Meta> in decorated<EventListener, namespace kboot_listeners> {
        if Meta.event_name == "*" || Meta.event_name == rec.event_type[..] {
            await Handler(ctx, rec, payload_json[..]);
            handled += 1;
        }
    }
    return handled;
}

// Drive all async `@EventListener` handlers for committed UoW events (avoids borrowing `root struct UnitOfWork` across await).
fn uow_dispatch_listeners<Ctx>(u: const UnitOfWork&, ctx: const Ctx&) -> i64 {
    let committed = match u.state { Committed => true, _ => false };
    if !committed { return 0; }
    let ctx_owner = ctx;
    var total: i64 = 0;
    for i in u.outbox_records.len {
        let rec = u.outbox_records[i];
        var pay: u8[..1023] = "";
        pay = clip(uow_outbox_payload(u, i), 1023);
        total += dispatch_domain_event(ctx_owner, rec, pay).join();
    }
    return total;
}

// Synchronous Domain Event Bus escape hatch (`@EventListenerSync` in `namespace kboot_listeners`).
fn dispatch_domain_event_sync<Ctx>(ctx: Ctx&, rec: const DomainEventRecord&, payload_json: const u8[:]) -> i64 {
    var handled: i64 = 0;
    const for <Name, Handler, Meta> in decorated<EventListenerSync, namespace kboot_listeners> {
        if Meta.event_name == "*" || Meta.event_name == rec.event_type[..] {
            Handler(ctx, rec, payload_json);
            handled += 1;
        }
    }
    return handled;
}

fn uow_dispatch_listeners_sync<Ctx>(u: const UnitOfWork&, ctx: Ctx&) -> i64 {
    let committed = match u.state { Committed => true, _ => false };
    if !committed { return 0; }
    var total: i64 = 0;
    for i in u.outbox_records.len {
        let rec = u.outbox_records[i];
        let payload = uow_outbox_payload(u, i);
        total += dispatch_domain_event_sync(ctx, rec, payload);
    }
    return total;
}

fn cqrs_manifest_json(out: u8[>..]&) {
    out.append("{\"commands\":[");
    var cc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<CommandHandler, namespace kboot_commands> {
        if cc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"command\":"); json::format_string(out, Meta.command);
        out.append(",\"mode\":\"async\"}");
        cc += 1;
    }
    const for <Name, Handler, Meta> in decorated<CommandHandlerSync, namespace kboot_commands> {
        if cc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"command\":"); json::format_string(out, Meta.command);
        out.append(",\"mode\":\"sync\"}");
        cc += 1;
    }
    out.append("],\"queries\":[");
    var qc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<QueryHandler, namespace kboot_queries> {
        if qc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"query\":"); json::format_string(out, Meta.query);
        out.append(",\"mode\":\"async\"}");
        qc += 1;
    }
    const for <Name, Handler, Meta> in decorated<QueryHandlerSync, namespace kboot_queries> {
        if qc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"query\":"); json::format_string(out, Meta.query);
        out.append(",\"mode\":\"sync\"}");
        qc += 1;
    }
    out.append("]}");
}

fn ddd_manifest_json(out: u8[>..]&) {
    out.append("{\"aggregates\":[");
    var ac: i64 = 0;
    const for <Name, AType, Meta> in decorated<Aggregate, namespace kboot_models> {
        if ac > 0 { out.push(','); }
        out.append("{\"type\":"); json::format_string(out, Name);
        out.append(",\"name\":"); json::format_string(out, Meta.name);
        out.append(",\"context\":"); json::format_string(out, Meta.context);
        out.push('}');
        ac += 1;
    }
    out.append("],\"commands\":[");
    var cc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<CommandHandler, namespace kboot_commands> {
        if cc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"command\":"); json::format_string(out, Meta.command);
        out.push('}');
        cc += 1;
    }
    const for <Name, Handler, Meta> in decorated<CommandHandlerSync, namespace kboot_commands> {
        if cc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"command\":"); json::format_string(out, Meta.command);
        out.push('}');
        cc += 1;
    }
    out.append("],\"queries\":[");
    var qc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<QueryHandler, namespace kboot_queries> {
        if qc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"query\":"); json::format_string(out, Meta.query);
        out.push('}');
        qc += 1;
    }
    const for <Name, Handler, Meta> in decorated<QueryHandlerSync, namespace kboot_queries> {
        if qc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"query\":"); json::format_string(out, Meta.query);
        out.push('}');
        qc += 1;
    }
    out.append("],\"listeners\":[");
    var lc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<EventListener, namespace kboot_listeners> {
        if lc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"event\":"); json::format_string(out, Meta.event_name);
        out.push('}');
        lc += 1;
    }
    const for <Name, Handler, Meta> in decorated<EventListenerSync, namespace kboot_listeners> {
        if lc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"event\":"); json::format_string(out, Meta.event_name);
        out.push('}');
        lc += 1;
    }
    out.append("]}");
}

// ---------------------------------------------------------------------------
// Functional Combinators & Fluent UFCS Chaining API
// ---------------------------------------------------------------------------

// DomainError railway-oriented combinators (zero-cost monomorphized trailing closures)
fn is_ok(e: DomainError) -> bool { return !is_err(e); }
fn http_status(e: DomainError) -> i32 { return error_http_status(e); }
fn format_json(e: DomainError, out: u8[>..]&) { format_error_json(e, out); }

fn map_message(e: DomainError, msg: const u8[:]) -> DomainError {
    if !is_err(e) { return e; }
    var out = e;
    out.message = clip(msg, 255);
    return out;
}

fn and_then<Next>(e: DomainError) -> DomainError {
    if is_err(e) { return e; }
    return Next();
}

fn or_else<Recover>(e: DomainError) -> DomainError {
    if !is_err(e) { return e; }
    return Recover(e);
}

fn tap_err<OnErr>(e: DomainError) -> DomainError {
    if is_err(e) { OnErr(e); }
    return e;
}

fn tap_ok<OnOk>(e: DomainError) -> DomainError {
    if !is_err(e) { OnOk(); }
    return e;
}

// Fluent Specification Pattern combinators
fn and(a: SpecResult, b: SpecResult) -> SpecResult { return spec_and(a, b); }
fn or(a: SpecResult, b: SpecResult) -> SpecResult { return spec_or(a, b); }
fn not(a: SpecResult, reason_if_satisfied: const u8[:]) -> SpecResult { return spec_not(a, reason_if_satisfied); }
fn to_error(a: SpecResult, field: const u8[:]) -> DomainError {
    if a.satisfied { return ok_err(); }
    return err_validation(field, a.reason[..]);
}

// Fluent Value Object, AggregateMeta, EventCollector & UnitOfWork UFCS methods
fn eq(a: EntityId, b: EntityId) -> bool { return entity_id_eq(a, b); }
fn add(a: Money, b: Money) -> Money, DomainError { return money_add(a, b); }
fn sub(a: Money, b: Money) -> Money, DomainError { return money_sub(a, b); }

fn touch(m: AggregateMeta&) -> AggregateMeta& { aggregate_touch(m); return m; }
fn soft_delete(m: AggregateMeta&) -> AggregateMeta& { aggregate_soft_delete(m); return m; }
fn mark_persisted(m: AggregateMeta&) -> AggregateMeta& { aggregate_mark_persisted(m); return m; }
fn check_optimistic(m: const AggregateMeta&, expected_version: i64) -> DomainError {
    return aggregate_check_optimistic(m, expected_version);
}
fn is_deleted(m: const AggregateMeta&) -> bool { return aggregate_is_deleted(m); }

fn record(c: EventCollector&, event_type: const u8[:], agg_type: const u8[:],
          meta: const AggregateMeta&, ctx: const CorrelationContext&,
          payload_json: const u8[:]) -> EventCollector& {
    let _ = collector_record(c, event_type, agg_type, meta, ctx, payload_json);
    return c;
}
fn payload(c: const EventCollector&, idx: i64) -> const u8[:] { return collector_payload(c, idx); }
fn clear(c: EventCollector&) -> EventCollector& { collector_clear(c); return c; }

fn begin(u: UnitOfWork&) -> DomainError { return uow_begin(u); }
fn mark_dirty(u: UnitOfWork&) -> DomainError { return uow_mark_dirty(u); }
fn stage_events(u: UnitOfWork&, src: EventCollector&) -> DomainError { return uow_stage_events(u, src); }
fn commit(u: UnitOfWork&) -> DomainError { return uow_commit(u); }
fn rollback(u: UnitOfWork&) -> UnitOfWork& { uow_rollback(u); return u; }
fn dispatch_events<Listener>(u: const UnitOfWork&) -> i64 {
    return uow_dispatch_events(u) { r, p => Listener(r, p); };
}
fn dispatch_listeners_sync<Ctx>(u: const UnitOfWork&, ctx: Ctx&) -> i64 { return uow_dispatch_listeners_sync(u, ctx); }

// Functional scoped UnitOfWork runner: auto-begin, auto-commit on OK, auto-rollback on error!
fn run<Body>(u: UnitOfWork&) -> DomainError {
    let eb = uow_begin(u);
    if is_err(eb) { return eb; }
    let res = Body();
    if is_err(res) {
        uow_rollback(u);
        return res;
    }
    return uow_commit(u);
}

// ---------------------------------------------------------------------------
// Kense OS First-Class Multi-Tenant Scope, Audit & Usage Meter Primitives
// ---------------------------------------------------------------------------

struct ProjectScope {
    org_id: u8[..63] = "",
    project_id: u8[..63] = "",
    actor_id: u8[..63] = "",
    policy_epoch: i64 = 0,
    request_id: u8[..63] = "",
    idempotency_key: u8[..127] = "",
}

checkfree fn tenant_id_valid(id: const u8[:]) -> bool {
    guard id.len > 0 && id.len <= 63 else { return false; }
    if id == "." || id == ".." { return false; }
    for i in 0..id.len {
        let c = id[i];
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        guard ok else { return false; }
        if c == '.' && i + 1 < id.len && id[i + 1] == '.' { return false; }
    }
    return true;
}

fn project_scope_new(org_id: const u8[:], project_id: const u8[:], actor_id: const u8[:],
                     policy_epoch: i64 = 1, request_id: const u8[:] = "",
                     idempotency_key: const u8[:] = "") -> ProjectScope {
    return ProjectScope {
        org_id: clip(org_id, 63),
        project_id: clip(project_id, 63),
        actor_id: clip(actor_id, 63),
        policy_epoch: policy_epoch,
        request_id: clip(request_id, 63),
        idempotency_key: clip(idempotency_key, 127),
    };
}

fn project_scope_validate(s: const ProjectScope&) -> DomainError {
    if !tenant_id_valid(s.org_id[..]) {
        return err_validation("org_id", "invalid organization identifier (1..63 safe ASCII chars)");
    }
    if !tenant_id_valid(s.project_id[..]) {
        return err_validation("project_id", "invalid project identifier (1..63 safe ASCII chars)");
    }
    if s.actor_id.len > 0 && !tenant_id_valid(s.actor_id[..]) {
        return err_validation("actor_id", "invalid actor identifier");
    }
    if s.policy_epoch < 0 {
        return err_validation("policy_epoch", "policy_epoch cannot be negative");
    }
    return ok_err();
}

fn project_scope_matches(a: const ProjectScope&, b: const ProjectScope&) -> bool {
    return a.org_id[..] == b.org_id[..] && a.project_id[..] == b.project_id[..];
}

fn project_scope_key(s: const ProjectScope&, out: u8[>..]&) {
    out.append(s.org_id[..]);
    out.push('/');
    out.append(s.project_id[..]);
}

// Reject stale browser tab / revoked authorization epoch before executing any tenant write.
checkfree fn tenant_epoch_check(current_epoch: i64, client_epoch: i64) -> DomainError {
    if current_epoch < 0 || client_epoch < 0 {
        return err_forbidden("invalid authorization policy epoch");
    }
    if client_epoch < current_epoch {
        return err_concurrency("stale policy_epoch: project membership or role changed");
    }
    return ok_err();
}

struct AuditEntry {
    seq: i64 = 0,
    org_id: u8[..63] = "",
    project_id: u8[..63] = "",
    actor_id: u8[..63] = "",
    request_id: u8[..63] = "",
    action: u8[..63] = "",
    resource_type: u8[..63] = "",
    resource_id: u8[..127] = "",
    prev_hash: u8[..64] = "",
    entry_hash: u8[..64] = "",
    created_at_ms: i64 = 0,
}

struct MeterReceipt {
    org_id: u8[..63] = "",
    project_id: u8[..63] = "",
    actor_id: u8[..63] = "",
    request_id: u8[..63] = "",
    metric: u8[..63] = "",
    resource_id: u8[..127] = "",
    generation: i64 = 1,
    units: i64 = 1,
    subject_version: i64 = 1,
    occurred_at_ms: i64 = 0,
}

fn meter_receipt_validate(r: const MeterReceipt&) -> DomainError {
    if !tenant_id_valid(r.org_id[..]) { return err_validation("org_id", "invalid org_id"); }
    if !tenant_id_valid(r.project_id[..]) { return err_validation("project_id", "invalid project_id"); }
    if r.request_id.len == 0 { return err_validation("request_id", "request_id is required for idempotent metering"); }
    if r.metric.len == 0 { return err_validation("metric", "metric name is required"); }
    if r.units <= 0 { return err_validation("units", "meter units must be positive"); }
    if r.generation < 0 { return err_validation("generation", "generation cannot be negative"); }
    return ok_err();
}

fn meter_receipt_dedup_key(r: const MeterReceipt&, out: u8[>..]&) {
    out.append(r.org_id[..]);
    out.push(':');
    out.append(r.project_id[..]);
    out.push(':');
    out.append(r.metric[..]);
    out.push(':');
    out.append(r.request_id[..]);
    out.push(':');
    format(out, r.generation);
}
