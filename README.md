# sluice

An API gateway in Rust for multi-tenant backends. It sits in front of your
services and, for every request, does four things:

1. **Routes** the path to an upstream service (longest prefix wins, whole segments only).
2. **Authenticates** the caller with an HS256 JWT that names its tenant and plan.
3. **Rate-limits** the tenant by plan, with a lock-free GCRA limiter.
4. **Forwards** the request over a pooled HTTP/1.1 client, with the verified
   identity in headers the upstream can trust.

Built on tokio, axum and hyper. The config reloads on `SIGHUP` without
dropping connections or resetting anyone's rate limit.

```
client ──► sluice ──► orders service      (x-tenant-id: acme, x-plan: pro, x-request-id: …)
            │
            ├─ 401  missing, forged or expired token
            ├─ 403  tenant id malformed, or plan unknown
            ├─ 429  over the plan's rate (Retry-After, x-ratelimit-remaining)
            └─ 502 / 504  upstream down / too slow
```

## Why the pieces are built this way

**Rate limiting is GCRA, one atomic integer per tenant.** GCRA (Generic Cell
Rate Algorithm) behaves like a token bucket, but it stores only one number per
key: the *theoretical arrival time*, the moment the bucket would be full again.
Checking a request is a compare-and-swap loop on an `AtomicU64`, so concurrent
requests for the same tenant never take a lock. Tenants live in a sharded
`DashMap`, so different tenants rarely touch the same shard lock. It also makes
eviction exact: a key whose arrival time has passed holds a full bucket, the
same as a key that was never seen, so dropping it changes nothing.

**Identity comes from the token, never from the client.** Any `x-tenant-id`,
`x-user-id` or `x-plan` header the client sends is removed and replaced with
values from the verified token. The `Authorization` header is not forwarded.
The JWT algorithm is pinned to HS256, so a token cannot choose `none` or a
different algorithm. Secrets shorter than 32 bytes are refused, and the secret
is read from an environment variable, never from the config file.

**It is a correct HTTP proxy.** Hop-by-hop headers (`Connection`,
`Transfer-Encoding`, `Upgrade`, ..., plus anything named in `Connection`) are
stripped in both directions, as RFC 9110 requires. `X-Forwarded-For` is
appended to, not overwritten. Bodies stream through without being buffered,
and every response carries an `x-request-id`: the client's one if it sent one,
otherwise a fresh UUID.

**Reloads are atomic.** Routes, plans and the token verifier are compiled
into one `Runtime` and swapped with `ArcSwap`, so a request never sees routes
from one config and plans from another. A config that fails validation is
refused and the running one stays. The limiter lives outside the swapped
state, so a reload never hands a tenant a fresh burst.

## Run it

```bash
cp sluice.example.toml sluice.toml
export SLUICE_JWT_SECRET=$(head -c 32 /dev/urandom | base64)

cargo run --release --example echo -- 127.0.0.1:9000 &   # a demo upstream
cargo run --release -- sluice.toml &

TOKEN=$(cargo run -q --release --example token -- acme pro)
curl -s localhost:8080/orders/7 -H "Authorization: Bearer $TOKEN"
# {"path":"/orders/7","tenant":"acme"}

kill -HUP $(pgrep -x sluice)     # reload sluice.toml
curl -s 127.0.0.1:9091/metrics   # Prometheus metrics (admin port)
```

The config file (see [`sluice.example.toml`](sluice.example.toml)):

```toml
listen = "0.0.0.0:8080"
admin_listen = "127.0.0.1:9091"

[auth]
secret_env = "SLUICE_JWT_SECRET"
issuer = "sluice-demo"

[plans.free]
rate_per_sec = 5
burst = 10

[[routes]]
prefix = "/billing"
upstream = "http://billing:8080"
strip_prefix = true       # /billing/invoices reaches billing as /invoices
timeout_ms = 5000
```

Unknown keys are rejected, and every problem in a file is reported at once.

Tokens carry `sub`, `tenant`, `plan` and `exp` (plus `iss`/`aud` when
configured). Tenant ids must be 2-63 lowercase letters, digits or dashes,
because they end up in headers, logs and limiter keys.

## Metrics

| Metric | Labels |
|---|---|
| `sluice_requests_total` | `route` (the prefix, never the raw path), `status` |
| `sluice_request_duration_seconds` (histogram) | `route` |
| `sluice_rate_limited_total` | `plan` |
| `sluice_auth_failures_total` | `reason`: missing, invalid, expired, bad_tenant |
| `sluice_upstream_errors_total` | `route`, `kind`: connect, timeout |
| `sluice_limiter_keys` | |

## Tests

```bash
cargo test
```

- **Limiter (unit, fake clock):** burst then refill at the sustained rate,
  exact `Retry-After`, independent keys, eviction that changes no outcome, and
  16 threads × 1000 calls on one key that admit exactly the burst, never more.
- **Auth:** forged signatures, a token that picks HS512, expired tokens, wrong
  audience, malformed tenants, short secrets.
- **End to end (real gateway, real upstream, real HTTP):** identity headers
  replace spoofed ones and the token is not forwarded; hop-by-hop headers are
  dropped; prefixes match whole segments and can be stripped; per-tenant 429s
  with `Retry-After`; 502 when the upstream is down and 504 when it is slow; a
  reload adds a route while keeping each tenant's spent allowance, and a bad
  reload is refused.

CI runs `cargo fmt --check`, `clippy -D warnings`, the tests, and a Docker build.

## Performance

Measured on a laptop (i7-1185G7, 8 threads) with the included
[`loadgen`](examples/loadgen.rs): 32 connections, 10 seconds, release builds.
The load generator, gateway and upstream all share the same 8 threads, so
these are lower bounds:

| | Throughput | p50 | p90 | p99 |
|---|---|---|---|---|
| echo upstream, direct | 58,600 req/s | 0.50 ms | 0.85 ms | 1.44 ms |
| through sluice (JWT check, rate limit, proxy) | 22,500 req/s | 1.36 ms | 2.01 ms | 2.94 ms |

A tenant on the free plan (5/s, burst 10) sending as fast as 4 connections
could for 3 seconds got 24 requests through (the burst of 10 plus 5 per
second) and 76,311 refusals. Refusals are cheap: p50 0.14 ms, since they never
reach the upstream.

Reproduce:

```bash
cargo run --release --example echo -- 127.0.0.1:9000 &
cargo run --release -- sluice.toml &
cargo run --release --example loadgen -- http://127.0.0.1:9000/orders/1 32 10
cargo run --release --example loadgen -- http://127.0.0.1:8080/orders/1 32 10 "$TOKEN"
```

## Layout

```
src/limiter.rs   GCRA limiter: AtomicU64 per key, CAS loop, exact eviction
src/auth.rs      JWT verification and tenant id rules
src/proxy.rs     route matching, upstream URIs, hop-by-hop header handling
src/app.rs       the pipeline, identity headers, metrics, atomic reload
src/config.rs    TOML config and validation
src/main.rs      listeners, SIGHUP reload, graceful shutdown, housekeeping
examples/        token minting, echo upstream, load generator
tests/           end-to-end gateway tests
```

## Limits and next steps

- Limits are per gateway process. Several replicas behind a load balancer each
  allow the full rate; a shared limiter (Redis with the same GCRA arithmetic in
  a Lua script) is the next step.
- HTTP/1.1 upstreams over plain HTTP only. TLS to upstreams and HTTP/2 would
  come with `hyper-rustls`.
- HS256 with one shared secret. Asymmetric keys from a JWKS endpoint would let
  an identity provider issue tokens without sharing the secret.
- No request body size limit at the gateway yet. Upstreams must enforce their own.
- The timeout covers the time to response headers. A slow response body
  after that is not cut off.
