// Guest-side bindings only. KSIP creates a fresh instance per invocation.
// No JS modules, filesystem, clocks, network or ambient environment are linked.
#include "router.h"
#include "quickjs.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

extern const uint32_t ksip_js_size;
extern const uint8_t ksip_js[];
static JSContext *ctx;
static JSValue route;
static uint64_t generation;
static uint32_t schema;

static bool invalid(router_host_error_t *err) {
    err->code = KSIP_ROUTING_TYPES_ERROR_CODE_INVALID_INPUT;
    router_string_dup(&err->detail, "invalid routing policy or decision");
    return false;
}

bool exports_router_initialize(router_initialization_t *config, router_host_error_t *err) {
    if (!config->generation || !config->state_schema || !ctx || generation) return invalid(err);
    generation = config->generation;
    schema = config->state_schema;
    return true;
}

// Freeze only a fresh VM and the compiled guest at build time. Wizer permits
// no host calls. Request data and generation are supplied later by KSIP.
__attribute__((export_name("wizer.initialize")))
void prepare(void) {
    JSRuntime *runtime = JS_NewRuntime();
    if (!runtime) __builtin_trap();
    JS_SetMemoryLimit(runtime, 12 * 1024 * 1024);
    ctx = JS_NewContext(runtime);
    if (!ctx) __builtin_trap();
    // Only the build tool's bundled bytecode is decoded, never SIP input.
    JSValue code = JS_ReadObject(ctx, ksip_js, ksip_js_size, JS_READ_OBJ_BYTECODE);
    if (JS_IsException(code)) __builtin_trap();
    JSValue result = JS_EvalFunction(ctx, code);
    if (JS_IsException(result)) __builtin_trap();
    JS_FreeValue(ctx, result);
    JSValue global = JS_GetGlobalObject(ctx);
    route = JS_GetPropertyStr(ctx, global, "ksipRoute");
    JS_FreeValue(ctx, global);
    if (!JS_IsFunction(ctx, route)) __builtin_trap();
}

static JSValue text(router_string_t s) {
    return JS_NewStringLen(ctx, s.len ? (const char *)s.ptr : "", s.len);
}

static JSValue decimal(uint64_t value) {
    char buf[24];
    snprintf(buf, sizeof buf, "%" PRIu64, value);
    return JS_NewString(ctx, buf);
}

static bool set(JSValue obj, const char *key, JSValue value) {
    return !JS_IsException(value) && JS_DefinePropertyValueStr(ctx, obj, key, value, JS_PROP_C_W_E) == 1;
}

static bool copy_text(JSValue obj, const char *key, router_string_t *out, size_t max) {
    JSValue v = JS_GetPropertyStr(ctx, obj, key);
    if (!JS_IsString(v)) return false;
    size_t n;
    const char *p = JS_ToCStringLen(ctx, &n, v);
    bool ok = p && n && n <= max && !memchr(p, 0, n)
        && !memchr(p, '\r', n) && !memchr(p, '\n', n);
    if (ok) router_string_dup(out, p);
    if (p) JS_FreeCString(ctx, p);
    JS_FreeValue(ctx, v);
    return ok;
}

static bool decode(JSValue d, router_decision_t *out) {
    if (!JS_IsObject(d)) return false;
    router_string_t kind;
    if (!copy_text(d, "kind", &kind, 16)) return false;
#define KIND(s) (kind.len == sizeof(s)-1 && !memcmp(kind.ptr, s, kind.len))
    if (KIND("drop")) {
        out->tag = KSIP_ROUTING_TYPES_DECISION_DROP;
    } else if (KIND("continue-native")) {
        out->tag = KSIP_ROUTING_TYPES_DECISION_CONTINUE_NATIVE;
    } else if (KIND("relay")) {
        out->tag = KSIP_ROUTING_TYPES_DECISION_RELAY;
        if (!copy_text(d, "uri", &out->val.relay.uri, 2048)) return false;
    } else if (KIND("respond")) {
        JSValue status = JS_GetPropertyStr(ctx, d, "status");
        double value;
        if (!JS_IsNumber(status) || JS_ToFloat64(ctx, &value, status) < 0 ||
            !(value >= 100 && value <= 699) || value != (uint16_t)value) return false;
        out->tag = KSIP_ROUTING_TYPES_DECISION_RESPOND;
        out->val.respond.status = (uint16_t)value;
        out->val.respond.reason.is_some = true;
        if (!copy_text(d, "reason", &out->val.respond.reason.val, 128)) return false;
    } else return false;
    router_string_free(&kind);
    return true;
}

bool exports_router_on_request(router_borrow_context_t handle, router_decision_t *out,
                               router_host_error_t *err) {
    static const char *transports[] = {"udp", "tcp", "tls", "ws", "wss"};
    ksip_routing_host_metadata_t m;
    bool read = ksip_routing_host_method_context_request_metadata(handle, &m, err);
    ksip_routing_host_context_drop_borrow(handle);
    if (!read) return false;
    if (!ctx || m.protocol >= 5) return invalid(err);
    JSValue req = JS_NewObject(ctx);
    bool ok = !JS_IsException(req) &&
        set(req, "method", text(m.method)) && set(req, "uri", text(m.request_uri)) &&
        set(req, "source", text(m.source_address)) && set(req, "listener", text(m.listener)) &&
        set(req, "transport", JS_NewString(ctx, transports[m.protocol])) &&
        set(req, "revision", decimal(m.revision)) &&
        set(req, "transactionId", m.transaction_id.is_some ? text(m.transaction_id.val) : JS_NULL) &&
        set(req, "generation", decimal(generation)) &&
        set(req, "stateSchema", JS_NewUint32(ctx, schema));
    ksip_routing_host_metadata_free(&m);
    if (!ok) return invalid(err);
    JSValue decision = JS_Call(ctx, route, JS_UNDEFINED, 1, &req);
    *out = (router_decision_t){0};
    ok = decode(decision, out);
    JS_FreeValue(ctx, decision);
    JS_FreeValue(ctx, req);
    return ok || invalid(err);
}

bool exports_router_on_event(router_borrow_context_t handle, router_event_t *event,
                             router_decision_t *out, router_host_error_t *err) {
    ksip_routing_host_context_drop_borrow(handle);
    out->tag = KSIP_ROUTING_TYPES_DECISION_DROP;
    return true;
}
