# url-codifier

Executes Python code on the server and sends back a redirect. Useful for downloadable urls that change.

Each short link (`/redirect/{key}`) maps to a small Python **snippet** that runs in an embedded
sandbox ([monty](https://crates.io/crates/monty)) every time the link is hit. The snippet's final
value must be a public `http(s)` URL, and visitors get a `302` to it. This lets a link's target be
computed dynamically — scraping the current download URL off a page, building a signed URL, etc.

## Quick start

```sh
# needs DATABASE_URL and ADMIN_PASSWORD (see the table below)
docker compose up --build
# → http://localhost:8000
```

| Env var          | Required | Description                              |
|------------------|----------|------------------------------------------|
| `DATABASE_URL`   | yes      | Postgres connection string               |
| `ADMIN_PASSWORD` | yes      | Password for the create page and APIs    |

The `handler` table is created/synced automatically on startup.

## Endpoints

| Route                    | Method   | Auth | Description                                    |
|--------------------------|----------|------|------------------------------------------------|
| `/`                      | GET      | –    | Create-page UI                                 |
| `/`                      | POST     | form | Create a handler (HTML form)                   |
| `/api/handlers`          | POST     | JSON | Create a handler: `{"code", "password"}` → `{"key", "url"}` |
| `/api/run`               | POST     | JSON | Run a snippet ad-hoc: `{"code", "password"}` → `{"result"}` |
| `/redirect/{key}`        | GET/HEAD | –    | Run the stored snippet, `302` to its URL       |
| `/download/{key}`        | GET/HEAD | –    | Run the snippet, proxy the URL as an attachment (`?file_name=name.zip` required) |
| `/static/{file}`         | GET      | –    | Static assets                                  |

Common statuses: `401` wrong/missing password, `404` unknown key or file, `400` snippet failed or
didn't return a valid public URL, `413` code too large, `429` too many failed logins, `502`
upstream fetch failed.

## Writing snippets

The snippet runs top-to-bottom and **its final expression's value is the result** — it must be a
string containing a public `http(s)` URL. Two helper functions are injected:

| Helper                              | Returns                                                                   |
|-------------------------------------|---------------------------------------------------------------------------|
| `fetch_data(url)`                   | Parsed JSON (`dict`/`list`) for JSON responses, otherwise body text (`"HTTP {status}"` on non-2xx) |
| `html_select(html, selector)`       | Text of the first CSS-selector match (`""` if none)                       |
| `html_select(html, selector, attr)` | That element's attribute, e.g. `"href"` (`""` if missing)                 |

### Example: plain redirect

```python
"https://example.com/releases/latest"
```

### Example: scrape the current download link off a page

```python
html = fetch_data("https://example.com/downloads")
html_select(html, "a.download-button", "href")
```

### Example: build a URL from scraped parts

```python
html = fetch_data("https://example.com/whats-new")
version = html_select(html, "span.version", "data-version")
f"https://example.com/files/app-{version}.zip"
```

### Example: JSON API (Jenkins-style)

`fetch_data` returns JSON responses as native Python `dict`/`list` values, so they can be
indexed directly:

```python
url = "https://ci.viaversion.com/"
job = "ViaVersion"

job_base_url = f"{url.strip('/')}/job/{job.strip('/')}"
job_versioned_url = f"{job_base_url.strip('/')}/lastStableBuild"
job_fetch_url = f"{job_versioned_url.strip('/')}/api/json"
job_fetch = fetch_data(job_fetch_url)

relative_path = job_fetch["artifacts"][0]["relativePath"]
job_final_url = job_fetch["url"]
f"{job_final_url.strip('/')}/artifact/{relative_path.strip('/')}"
```

> Migrating from the old Python version: snippets are now evaluated as-is — there is no automatic
> `main()` call and no `async`/`await`; `fetch_data` is synchronous from the snippet's point of
> view. Just end the snippet with the expression you want returned.

### Using the download endpoint

Point a client at `/download/{key}?file_name=app.zip`; the server runs the snippet, fetches the
resulting URL, and streams it back as an `attachment` with the upstream content type.

```sh
curl -L -o app.zip "https://your-host/download/<key>?file_name=app.zip"
```

## Limits

- Snippet code: 64 KiB per request
- Fetched/downloaded responses: 10 MiB (streamed, aborted at the cap)
- Sandbox: 15 s per execution feed and per host turn, 30 s total sleep, 64 MiB memory,
  1000 host calls, recursion depth 1000
- Outbound HTTP: 20 s timeout, at most 5 redirects
- Admin password: 10 failed attempts per client IP per minute → `429`

## Security notes

- **SSRF protection**: every outbound fetch is restricted to globally routable IPs
  (no loopback/private/link-local/multicast). DNS results are pinned at connect time via a custom
  resolver, so DNS rebinding and redirect hops to internal addresses (e.g. cloud metadata) are
  blocked. Only `http`/`https` schemes are accepted.
- **Subresource integrity**: the CodeMirror CDN assets in the create page carry `integrity`
  hashes; update them if you bump the CDN versions.
- **Proxy headers**: rate limiting keys on `X-Real-IP` / `X-Forwarded-For`. These are only
  trustworthy when the pod is reachable exclusively through your reverse proxy (Traefik); don't
  expose the pod directly.
- The admin password is never echoed back into pages.

## Development

```sh
cargo build
cargo test          # unit tests for templates, sandbox semantics, SSRF blocking
cargo clippy
cargo run           # with DATABASE_URL / ADMIN_PASSWORD set; serves on :8000
```

Templates live in `templates/` (Handlebars) and assets in `static/`; both are copied into the
Docker image and read from the working directory at runtime.