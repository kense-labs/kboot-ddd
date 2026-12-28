import std;
import kboot_ddd from "..";

@kboot_ddd::BoundedContext("billing", "1.0.0")
struct BillingContext {
    id: i64 = 0,
}

@kboot_ddd::Aggregate("Invoice", "billing")
struct Invoice {
    meta: kboot_ddd::AggregateMeta,
    total: kboot_ddd::Money,
}

@kboot_ddd::EventListener("invoice.paid")
async fn on_invoice_paid(payload: const u8[:]) -> i64 {
    return payload.len;
}

@kboot_ddd::Command("billing.pay_invoice")
struct PayInvoiceCmd { amount: i64 = 0 }

@kboot_ddd::Query("billing.get_invoice")
struct GetInvoiceQuery { id: i64 = 0 }

struct CqrsTestCtx { fee: i64 = 5 }

@kboot_ddd::CommandHandler("billing.pay_invoice")
async fn kboot_commands::execute(ctx: const CqrsTestCtx&, cmd: PayInvoiceCmd) -> i64, kboot_ddd::DomainError {
    if cmd.amount <= 0 { return 0, kboot_ddd::err_validation("amount", "must be positive"); }
    return cmd.amount + ctx.fee, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("billing.get_invoice")
async fn kboot_queries::ask(ctx: const CqrsTestCtx&, q: GetInvoiceQuery) -> i64, kboot_ddd::DomainError {
    return q.id * 10 + ctx.fee, kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("billing.pay_invoice_sync")
fn kboot_commands::execute_sync(ctx: const CqrsTestCtx&, cmd: PayInvoiceCmd) -> i64, kboot_ddd::DomainError {
    return cmd.amount + ctx.fee, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("billing.get_invoice_sync")
fn kboot_queries::ask_sync(ctx: const CqrsTestCtx&, q: GetInvoiceQuery) -> i64, kboot_ddd::DomainError {
    return q.id * 10 + ctx.fee, kboot_ddd::ok_err();
}

fn test_value_objects() {
    let eid = kboot_ddd::entity_id_new("ws");
    assert(starts_with(eid.raw[..], "ws_"));
    assert(eid.raw.len == 39);

    let parsed, ok1 = kboot_ddd::entity_id_from("ws_abc-123");
    assert(ok1 && parsed.raw[..] == "ws_abc-123");
    let _, bad1 = kboot_ddd::entity_id_from("bad id!");
    assert(!bad1);

    let em, ok_em = kboot_ddd::email_parse("  Roy@Kense.AI ");
    assert(ok_em && em.value[..] == "roy@kense.ai");
    let _, bad_em = kboot_ddd::email_parse("not-an-email");
    assert(!bad_em);
    let _, bad_em2 = kboot_ddd::email_parse("<script>@evil.com");
    assert(!bad_em2);
    let _, bad_em3 = kboot_ddd::email_parse("a@b..c");
    assert(!bad_em3);

    let sl, ok_sl = kboot_ddd::slug_parse("KSpace-Core_1");
    assert(ok_sl && sl.value[..] == "kspace-core_1");
    let _, bad_sl = kboot_ddd::slug_parse("-bad--slug");
    assert(!bad_sl);

    let m1, mok1 = kboot_ddd::money_new(1500, "USD");
    let m2, mok2 = kboot_ddd::money_new(500, "USD");
    let m3, mok3 = kboot_ddd::money_new(100, "EUR");
    assert(mok1 && mok2 && mok3);
    let sum, e1 = kboot_ddd::money_add(m1, m2);
    assert(!kboot_ddd::is_err(e1) && sum.amount_minor == 2000);
    let _, e2 = kboot_ddd::money_add(m1, m3);
    assert(kboot_ddd::is_err(e2) && kboot_ddd::error_http_status(e2) == 422);
}

fn test_aggregate_events_and_uow() {
    var inv = Invoice {
        meta: kboot_ddd::aggregate_create("inv"),
        total: kboot_ddd::Money { amount_minor: 9900, currency: "USD" },
    };
    assert(inv.meta.version == 1);
    assert(!kboot_ddd::is_err(kboot_ddd::aggregate_check_optimistic(inv.meta, 0)));
    assert(kboot_ddd::is_err(kboot_ddd::aggregate_check_optimistic(inv.meta, 2)));

    let ctx = kboot_ddd::correlation_new("human", "roy@kense.ai", "ws_1");
    var events = kboot_ddd::EventCollector { .. };
    kboot_ddd::aggregate_touch(inv.meta);
    let _ = kboot_ddd::collector_record(events, "invoice.paid", "Invoice", inv.meta, ctx, "{\"amount\":9900}");
    assert(events.records.len == 1);

    var json_out: u8[>..] = [];
    kboot_ddd::format_domain_event_json(events, 0, json_out);
    assert(find(json_out, "\"event_type\":\"invoice.paid\"") >= 0);
    assert(find(json_out, "\"causation_id\":\"\"") >= 0);
    assert(find(json_out, "\"amount\":9900") >= 0);

    // Malformed payload must not inject top-level JSON keys
    var bad_events = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(bad_events, "evil.ev", "Invoice", inv.meta, ctx, "{},\"admin\":true");
    var safe_ev: u8[>..] = [];
    kboot_ddd::format_domain_event_json(bad_events, 0, safe_ev);
    assert(find(safe_ev, "\"admin\":true") < 0);
    assert(find(safe_ev, "\"payload\":{}") >= 0);
    // Reject non-RFC-8259 VT/FF whitespace in JSON payload validation & preserve full UUID entropy on long prefix
    assert(!kboot_ddd::is_valid_json_value("\x0b{\"a\":1}\x0c"));
    let long_id1 = kboot_ddd::entity_id_new("very_long_aggregate_prefix_exceeding_30_bytes");
    let long_id2 = kboot_ddd::entity_id_new("very_long_aggregate_prefix_exceeding_30_bytes");
    assert(long_id1.raw[..] != long_id2.raw[..]);
    // Pass-3 regression: RFC 1035 domain label <= 63 bytes in email_parse
    let _, em64_ok = kboot_ddd::email_parse("a@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com");
    assert(!em64_ok);
    // Pass-4 regressions: UTF-8 safe clip, negative cap, CTL rejection in ValueObjects, numeric TLD rejection, I64_MAX touch saturation
    let utf8_clipped = kboot_ddd::clip("a中", 2);
    assert(utf8_clipped == "a");
    assert(kboot_ddd::clip("abc", -5).len == 0);
    let _, ctl_em = kboot_ddd::email_parse("\r\nalice@example.com\n");
    let _, num_tld = kboot_ddd::email_parse("a@b.12");
    let _, ctl_sl = kboot_ddd::slug_parse("\nslug-ok");
    assert(!ctl_em && !num_tld && !ctl_sl);
    var max_m = kboot_ddd::aggregate_reconstitute("m1", kboot_ddd::I64_MAX_VAL, 1, 1, 0);
    kboot_ddd::aggregate_touch(max_m);
    assert(max_m.version == kboot_ddd::I64_MAX_VAL);

    var uow = kboot_ddd::UnitOfWork { .. };
    assert(!kboot_ddd::is_err(kboot_ddd::uow_begin(uow)));
    assert(!kboot_ddd::is_err(kboot_ddd::uow_mark_dirty(uow)));
    assert(!kboot_ddd::is_err(kboot_ddd::uow_stage_events(uow, events)));
    assert(events.records.len == 0);
    assert(uow.outbox_records.len == 1);
    assert(!kboot_ddd::is_err(kboot_ddd::uow_commit(uow)));
    // Rollback after commit must be a no-op preserving committed outbox records
    kboot_ddd::uow_rollback(uow);
    assert(uow.outbox_records.len == 1);

    // Verify compile-time decorator discovery over DDD annotations
    let bc = decorator_metadata<kboot_ddd::BoundedContext, BillingContext>();
    assert(bc.name == "billing" && bc.version == "1.0.0");
    let agg = decorator_metadata<kboot_ddd::Aggregate, Invoice>();
    assert(agg.name == "Invoice" && agg.context == "billing");
    let cctx = CqrsTestCtx { fee: 5 };

    var dispatched: i64 = 0;
    const for <N, F, M> in decorated<kboot_ddd::EventListener, namespace ::> {
        if M.event_name == "invoice.paid" {
            dispatched += F(kboot_ddd::uow_outbox_payload(uow, 0)).join();
        }
    }
    assert(dispatched == 15);

    let sync_paid, sync_err = kboot_ddd::dispatch_command_sync<i64>(cctx, PayInvoiceCmd { amount: 42 });
    assert(sync_err.is_ok() && sync_paid == 47);
    let sync_query, sync_query_err = kboot_ddd::dispatch_query_sync<i64>(cctx, GetInvoiceQuery { id: 3 });
    assert(sync_query_err.is_ok() && sync_query == 35);

    // Async-First compile-time CQRS Command & Query Bus + manifest
    let paid, perr = kboot_ddd::dispatch_command<i64>(cctx, PayInvoiceCmd { amount: 100 }).join();
    assert(perr.is_ok() && paid == 105);
    let _, bad_err = kboot_ddd::dispatch_command<i64>(cctx, PayInvoiceCmd { amount: 0 }).join();
    assert(!bad_err.is_ok() && bad_err.http_status() == 422);
    let qres, qerr = kboot_ddd::dispatch_query<i64>(cctx, GetInvoiceQuery { id: 3 }).join();
    assert(qerr.is_ok() && qres == 35);
    var cman: u8[>..] = [];
    kboot_ddd::cqrs_manifest_json(cman);
    assert(find(cman[..], "\"command\":\"billing.pay_invoice\"") >= 0 && find(cman[..], "\"query\":\"billing.get_invoice\"") >= 0);
}

fn test_specifications_and_errors() {
    let s1 = kboot_ddd::spec_ok();
    let s2 = kboot_ddd::spec_fail("insufficient funds");
    assert(!kboot_ddd::spec_and(s1, s2).satisfied);
    assert(kboot_ddd::spec_or(s1, s2).satisfied);
    assert(!kboot_ddd::spec_not(s1, "must not hold").satisfied);

    var out: u8[>..] = [];
    let e = kboot_ddd::err_validation("email", "must be valid");
    kboot_ddd::format_error_json(e, out);
    assert(find(out, "\"status\":422") >= 0);
    assert(find(out, "\"field\":\"email\"") >= 0);

    // Wave-1 coverage: fast_trace_id, entity_id_eq, err_not_found, money_sub currency mismatch,
    // aggregate_soft_delete/is_deleted, spec_or branches, UoW lifecycle guard errors
    var tid: u8[>..] = [];
    kboot_ddd::fast_trace_id("trc", tid);
    assert(tid.len == 20);
    let trc2 = kboot_ddd::fast_trace_id_trc();
    assert(trc2.len > 0);
    assert(kboot_ddd::now_sec() > 0);
    let id_a = kboot_ddd::entity_id_new("usr");
    assert(kboot_ddd::entity_id_eq(id_a, id_a));
    let id_b = kboot_ddd::entity_id_new("usr");
    assert(!kboot_ddd::entity_id_eq(id_a, id_b));

    let enf = kboot_ddd::err_not_found("not_found", "missing item");
    assert(kboot_ddd::is_err(enf) && kboot_ddd::error_http_status(enf) == 404);
    assert(kboot_ddd::error_http_status(kboot_ddd::err_unauthorized("u")) == 401);
    assert(kboot_ddd::error_http_status(kboot_ddd::err_forbidden("f")) == 403);
    assert(kboot_ddd::error_http_status(kboot_ddd::err_conflict("c", "cm")) == 409);
    assert(kboot_ddd::error_http_status(kboot_ddd::err_rate_limited("r")) == 429);
    assert(kboot_ddd::error_http_status(kboot_ddd::err_infra("i", "im")) == 500);

    let m_usd = kboot_ddd::Money { amount_minor: 500, currency: "USD" };
    let m_usd2 = kboot_ddd::Money { amount_minor: 120, currency: "USD" };
    let m_diff, em_ok = kboot_ddd::money_sub(m_usd, m_usd2);
    assert(!kboot_ddd::is_err(em_ok) && m_diff.amount_minor == 380);
    let m_eur = kboot_ddd::Money { amount_minor: 100, currency: "EUR" };
    let _, em_sub = kboot_ddd::money_sub(m_usd, m_eur);
    assert(kboot_ddd::is_err(em_sub));

    var agg = kboot_ddd::aggregate_create("doc");
    assert(!kboot_ddd::aggregate_is_deleted(agg));
    assert(!kboot_ddd::is_err(kboot_ddd::aggregate_soft_delete(agg)));
    assert(kboot_ddd::aggregate_is_deleted(agg));
    assert(kboot_ddd::is_err(kboot_ddd::aggregate_soft_delete(agg)));
    assert(agg.version == 2);
    kboot_ddd::aggregate_mark_persisted(agg);
    assert(agg.loaded_version == agg.version);

    var man: u8[>..] = [];
    kboot_ddd::ddd_manifest_json(man);
    assert(man.len > 2);

    let sor1 = kboot_ddd::spec_or(kboot_ddd::spec_fail("fa"), kboot_ddd::spec_ok());
    assert(sor1.satisfied);
    let sor2 = kboot_ddd::spec_or(kboot_ddd::spec_fail("fa"), kboot_ddd::spec_fail("fb"));
    assert(!sor2.satisfied);

    var uow = kboot_ddd::UnitOfWork { .. };
    var col = kboot_ddd::EventCollector { .. };
    assert(kboot_ddd::is_err(kboot_ddd::uow_mark_dirty(uow)));
    assert(kboot_ddd::is_err(kboot_ddd::uow_stage_events(uow, col)));
    assert(kboot_ddd::is_err(kboot_ddd::uow_commit(uow)));
    assert(!kboot_ddd::is_err(kboot_ddd::uow_begin(uow)));
    assert(kboot_ddd::is_err(kboot_ddd::uow_begin(uow)));
    assert(!kboot_ddd::is_err(kboot_ddd::uow_commit(uow)));
}

fn test_functional_and_fluent() {
    // 1. Railway-oriented DomainError combinators
    var ok_taps: i64 = 0;
    var err_taps: i64 = 0;
    let recovered = kboot_ddd::ok_err()
        .tap_ok() { ok_taps += 1; }
        .and_then() { kboot_ddd::err_validation("email", "bad") }
        .map_message("invalid email address")
        .and_then() { kboot_ddd::err_infra("never", "skipped") }
        .tap_err() { e => err_taps += 1; assert(e.http_status() == 422); }
        .or_else() { e =>
            var ej: u8[>..] = [];
            e.format_json(ej);
            assert(find(ej, "invalid email address") >= 0);
            kboot_ddd::ok_err()
        };
    assert(recovered.is_ok() && ok_taps == 1 && err_taps == 1);
    assert(kboot_ddd::ok_err().map_message("ignored").is_ok());
    assert(kboot_ddd::ok_err().or_else() { e => e }.is_ok());

    // 2. Fluent Specification combinators
    let s1 = kboot_ddd::spec_ok()
        .and(kboot_ddd::spec_fail("low_stock").or(kboot_ddd::spec_ok()))
        .not("must_not_match");
    assert(s1.to_error("order").is_err());
    assert(kboot_ddd::spec_ok().to_error("order").is_ok());

    // 3. Fluent Value Objects, AggregateMeta, EventCollector & scoped UnitOfWork.run()
    let id1 = kboot_ddd::entity_id_new("ord");
    assert(id1.eq(id1));
    let m1, _ = kboot_ddd::money_new(100, "USD");
    let m2, _ = kboot_ddd::money_new(50, "USD");
    let msum, esum = m1.add(m2);
    assert(esum.is_ok() && msum.amount_minor == 150);
    let mdiff, ediff = msum.sub(m2);
    assert(ediff.is_ok() && mdiff.amount_minor == 100);

    var meta = kboot_ddd::aggregate_create("ord");
    meta.touch().mark_persisted();
    assert(meta.check_optimistic(meta.version).is_ok());
    meta.soft_delete();
    assert(meta.is_deleted());

    let ctx = kboot_ddd::CorrelationContext { correlation_id: "c1", causation_id: "c0", .. };
    var col = kboot_ddd::EventCollector { .. };
    col.record("order.created", "Order", meta, ctx, "{\"ok\":true}");
    assert(col.payload(0) == "{\"ok\":true}");

    var uow = kboot_ddd::UnitOfWork { .. };
    let uerr_fail = uow.run() {
        uow.mark_dirty().and_then() { kboot_ddd::err_conflict("dup", "rollback me") }
    };
    assert(uerr_fail.is_err());
    let uerr_ok = uow.run() {
        uow.mark_dirty().and_then() { uow.stage_events(col) }
    };
    assert(uerr_ok.is_ok());
    var dispatched: i64 = 0;
    let nd = uow.dispatch_events() { rec, pay =>
        let _ = rec; let _ = pay;
        dispatched += 1;
    };
    assert(nd == 1 && dispatched == 1);
    var dummy_ctx: i64 = 0;
    assert(uow.dispatch_listeners_sync(dummy_ctx) == 0);
    assert(uow.begin().is_ok());
    assert(uow.run() { kboot_ddd::ok_err() }.is_err()); // already active
    assert(uow.commit().is_ok());
    let _ = uow.rollback();
    let _ = col.clear();
}

fn test_kense_project_scope_and_meter() {
    let sc1 = kboot_ddd::project_scope_new("org-acme", "proj-alpha", "user_1", 3, "req_1", "idem_1");
    assert(kboot_ddd::project_scope_validate(sc1).is_ok());
    let sc2 = kboot_ddd::project_scope_new("org-beta", "proj-alpha", "user_1", 3, "req_2", "");
    assert(!kboot_ddd::project_scope_matches(sc1, sc2));
    var sk: u8[>..] = [];
    kboot_ddd::project_scope_key(sc1, sk);
    assert(sk[..] == "org-acme/proj-alpha");

    // Reject path traversal & SQL injection in org/project IDs
    let bad_org = kboot_ddd::project_scope_new("../evil", "p", "u", 1, "", "");
    let bad_proj = kboot_ddd::project_scope_new("org", "p'; DROP TABLE x;--", "u", 1, "", "");
    let bad_ep = kboot_ddd::project_scope_new("org", "p", "u", -1, "", "");
    assert(kboot_ddd::project_scope_validate(bad_org).is_err());
    assert(kboot_ddd::project_scope_validate(bad_proj).is_err());
    assert(kboot_ddd::project_scope_validate(bad_ep).is_err());

    // Epoch check rejects stale tab / revoked authorization
    assert(kboot_ddd::tenant_epoch_check(3, 3).is_ok());
    assert(kboot_ddd::tenant_epoch_check(3, 2).http_status() == 409);
    assert(kboot_ddd::tenant_epoch_check(-1, 1).http_status() == 403);

    // Usage meter receipt validation & deterministic dedup key
    let mr = kboot_ddd::MeterReceipt {
        org_id: "org-acme", project_id: "proj-alpha", actor_id: "user_1",
        request_id: "req_42", metric: "repo.create", resource_id: "repo_9",
        generation: 2, units: 1, subject_version: 1, occurred_at_ms: 1000,
    };
    assert(kboot_ddd::meter_receipt_validate(mr).is_ok());
    var dk: u8[>..] = [];
    kboot_ddd::meter_receipt_dedup_key(mr, dk);
    assert(dk[..] == "org-acme:proj-alpha:repo.create:req_42:2");
    let bad_mr = kboot_ddd::MeterReceipt { org_id: "org-acme", project_id: "p", request_id: "r", metric: "m", units: 0, .. };
    assert(kboot_ddd::meter_receipt_validate(bad_mr).is_err());
}

var g_listener_hits: i64 = 0;

struct ListenerTestCtx {
    tag: i64 = 1,
}

@kboot_ddd::EventListener("order.created")
async fn kboot_listeners::on_order_created_async(ctx: const ListenerTestCtx&, rec: kboot_ddd::DomainEventRecord, payload_json: const u8[:]) {
    let _ = ctx; let _ = rec;
    if payload_json.len > 0 { g_listener_hits += 1; }
}

fn test_uow_async_listeners() {
    g_listener_hits = 0;
    let ctx = ListenerTestCtx { tag: 1 };
    var meta = kboot_ddd::aggregate_create("ord");
    let corr = kboot_ddd::correlation_new("human", "u1", "ws1");
    var col = kboot_ddd::EventCollector { .. };
    let _ = col.record("order.created", "Order", meta, corr, "{\"ok\":true}");
    var uow = kboot_ddd::UnitOfWork { .. };
    assert(uow.begin().is_ok() && uow.stage_events(col).is_ok() && uow.commit().is_ok());
    assert(kboot_ddd::uow_dispatch_listeners(uow, ctx) == 1);
    assert(g_listener_hits == 1);
}

fn main() {
    test_value_objects();
    test_aggregate_events_and_uow();
    test_specifications_and_errors();
    test_functional_and_fluent();
    test_kense_project_scope_and_meter();
    test_uow_async_listeners();
    print("kboot_ddd tests passed");
}
