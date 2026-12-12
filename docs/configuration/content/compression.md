---
title: "Configuration: HTTP compression"
description: "On-the-fly and pre-compressed response compression, with algorithm preference and ETag handling."
---

Ferron compresses response bodies when the client accepts a supported encoding. It can also serve pre-compressed sidecar files from disk.

Dynamic compression comes from the `http-compression` module. Static file compression comes from the static file module. See [Static file serving](/docs/configuration/content/static-files#compression) for the static side.

## Algorithm selection

Ferron uses a fixed preference order, not the order in the client header:

1. Zstandard. Best ratio for text, fast decoding.
2. Brotli. Strong ratio, widely supported.
3. gzip. The most widely supported algorithm.
4. Deflate. Similar to gzip without the CRC checksum overhead. Less common.

```text
Accept-Encoding: gzip, br, zstd
```

For this header Ferron selects Zstandard, even though the client listed gzip first. If the header is missing or lists no supported algorithm, Ferron sends the response uncompressed (`identity`).

## Configuration

Static files and dynamic responses use separate directives. Do not mix them up.

### Static file compression

`compressed [bool]` (`http-static`) enables on-the-fly compression for files served from `root`. Ferron compresses files larger than 256 bytes that have a compressible extension. Default: `compressed true`.

A named host does not inherit `compressed` from the wildcard `*` host. It still inherits from global defaults, and a `location` block inherits from its host.

### Dynamic response compression

`dynamic_compressed [bool]` (`http-compression`) enables on-the-fly compression for dynamic bodies, such as reverse proxy, FastCGI, and CGI responses. Use it when a backend returns compressible text without compressing it itself. Default: `dynamic_compressed false`.

Ferron never compresses `101 Switching Protocols`, `206 Partial Content` or `304 Not Modified` responses. Protocol upgrades such as WebSockets pass through unchanged. A `206` body is a byte range of the uncompressed content, and its `Content-Range` counts uncompressed bytes, so it is passed through as is. A response whose `Cache-Control` has the `no-transform` directive is also passed through as is, since RFC 9111 forbids a proxy to change its content. So is a response whose `Cache-Control` has a malformed element, because that element may have been `no-transform`.

### Pre-compressed sidecar files

`precompressed [bool]` (`http-static`) serves sidecar files such as `style.css.zst` or `app.js.br` instead of compressing on the fly. Ferron checks for a sidecar next to the original file, based on the algorithms in `Accept-Encoding`. Default: `precompressed false`.

A named host does not inherit `precompressed` from the wildcard `*` host. It still inherits from global defaults, and a `location` block inherits from its host.

The `ferron-precompress` utility writes these sidecar files for the files and directories you pass to it. When arguments overlap, such as `dist dist/app.js`, each file is compressed once. If a file's directory cannot be resolved, the utility stops with an error.

```ferron
example.com {
    root /srv/www/example
    compressed
    dynamic_compressed
    precompressed
}
```

### Dictionary deltas (RFC 9842)

`precompressed_dictionaries [bool]` (`http-static`) serves the `dcz` and `dcb` deltas that `ferron-precompress --dictionaries` writes for versioned assets. A browser that kept an earlier version of a file, such as `app.0c1d2e3f.js`, gets a delta against it instead of the whole new `app.3f9a1c2b.js`. See [Compression Dictionary Transport](https://www.rfc-editor.org/rfc/rfc9842). Default: `precompressed_dictionaries false`.

A named host does not inherit `precompressed_dictionaries` from the wildcard `*` host. It still inherits from global defaults, and a `location` block inherits from its host. The directive does not need `precompressed`. When both are on, a delta takes precedence over a `.zst` or `.br` sidecar.

```ferron
example.com {
    root /srv/www/example
    precompressed
    precompressed_dictionaries
}
```

Ferron sends a delta only when all of these hold:

- Ferron would compress the file: `compressed` is on, the file is larger than 256 bytes, its extension is compressible, and the user agent is not one with known compression bugs.
- The request arrived over HTTPS. Browsers send `Available-Dictionary` only in secure contexts.
- The request has one `Available-Dictionary` header with a SHA-256 hash.
- `Accept-Encoding` lists `dcz` or `dcb` with a weight above 0.
- The fetch metadata check in RFC 9842 section 9.3.3 passes. The static file stage does not know the response's `Access-Control-Allow-Origin`, so it refuses a cross-origin `cors` request.
- The sidecar for that hash exists, is not older than the file, and its header names the same hash.
- The request has no satisfiable `Range` header. Range responses stay uncompressed.

Otherwise Ferron serves the file as it would without dictionaries.

A delta response has `Content-Encoding: dcz` or `Content-Encoding: dcb`. Its ETag names the dictionary, for example `W/"abc123-precompress-dcz-<hash in hex>"`.

Over HTTPS, Ferron also adds `Use-As-Dictionary` to `200` responses for versioned file names when compression is possible. The `match` pattern covers every version of the file in the same directory:

```text
Use-As-Dictionary: match="/js/app.*.js"
```

Ferron sends no `Use-As-Dictionary` header when the path has a character that is special in a URL pattern, such as `*`, `:`, `(`, `?`, or `{`.

> [!important]
> Ferron compares modification times to detect stale deltas. If a deploy copies files without keeping their modification times, deltas can look older than their assets and Ferron stops sending them. Copy with `rsync -a` or `cp -p`, or run `ferron-precompress` after the copy.

### Dictionary compression for dynamic responses (RFC 9842)

`compression_dictionary <file> <match>` (`http-compression`) compresses dynamic responses against a dictionary file, such as the shared HTML template of your pages. A browser that holds the dictionary downloads only what differs from it. It needs `dynamic_compressed`. You can set it more than once.

```ferron
example.com {
    dynamic_compressed
    compression_dictionary /etc/ferron/dictionaries/articles.dict "/articles/*"
    proxy http://127.0.0.1:3000
}
```

- `<file>` is read and hashed with SHA-256 when the configuration loads. It must be a non-empty regular file of at most 16,777,200 bytes, the largest Brotli window minus 16 bytes. Ferron checks the size before reading, so an oversized file is refused without being loaded into memory. A file that changes on disk is picked up on the next configuration load.
- `<match>` is the URL pattern the dictionary applies to (RFC 9842 section 2.1.1). Ferron accepts an absolute path of literal characters and `*`. Each `*` matches any run of characters, `/` included, and matching is case-sensitive on the percent-encoded path. Characters that are special in a URL pattern, such as `:`, `(`, `?`, `+`, `{`, `\`, and `#`, are refused. A pattern that starts with `//` is refused too, because the dictionary URL built from it would point browsers at another host.

Over HTTPS, Ferron does three things:

1. It serves the dictionary at `<directory>.dictionary/<hash in hex>-<pattern id>`, where `<directory>` is the part of the pattern up to the last `/` before the first `*`, and `<pattern id>` is the first 16 hex digits of the SHA-256 of the pattern. For `/articles/*` that is `/articles/.dictionary/<hash>-<pattern id>`. The pattern id gives one file configured under two patterns two URLs, each answering with its own pattern. The response carries `Use-As-Dictionary: match="<match>"` and `Cache-Control: private, max-age=31536000, immutable`. The URL changes whenever the file does, so browsers can keep it. It is `private` because the dictionary may be served after authentication, and a shared cache must not hand it to later clients. It may itself get ordinary compression.
2. It adds `Link: <dictionary URL>; rel="compression-dictionary"` to compressible responses on matching paths, so the browser fetches the dictionary when idle.
3. When a request on a matching path sends `Available-Dictionary` with the dictionary's hash, it compresses the response with `dcz` or `dcb` against it.

Ferron sends a dictionary-compressed response only when all of these hold:

- `dynamic_compressed` is on, the response has no `Content-Encoding` yet, its status is not `101`, `206` or `304`, its `Cache-Control` has no `no-transform`, its type is compressible, and the user agent is not one with known compression bugs.
- The request arrived over HTTPS.
- The request has one `Available-Dictionary` header with a SHA-256 hash, and that hash belongs to a dictionary whose pattern matches the request path.
- `Accept-Encoding` lists `dcz` or `dcb` with a weight above 0. The client's weights decide between them; on a tie Ferron prefers `dcz`.
- The fetch metadata check in RFC 9842 section 9.3.3 passes. A cross-origin `cors` request passes when the response's `Access-Control-Allow-Origin` is `*` or equals the request's `Origin`. Only a header sent by the backend or handler counts. Ferron's own `cors` and `header` directives add their headers after compression, so with them a cross-origin `cors` request gets ordinary compression.

Otherwise Ferron compresses the response as it would without a dictionary. Over plain HTTP, Ferron sends no `Link` header, does not serve the dictionary URL, and leaves `Vary` as it would without a dictionary.

The encoders use the same level as plain dynamic compression (4). The window covers the dictionary plus the response's `Content-Length`, or plus the dictionary's length when the response has none, within the limits RFC 9842 sets for clients.

Responses are compressed as they stream from the backend, as with the other dynamic encodings.

Ferron serves the dictionary URL after the stages that can refuse a request, such as `basic_auth`, forwarded authentication, rate limiting and abuse protection. A dictionary inside a protected `location` is therefore only served to clients that may see its pages. Response control rules such as `status`, `abort`, `allow` and `block` also apply to it. The dictionary URL is answered before reverse proxying, FastCGI, SCGI, CGI and static files.

Each dictionary-compressed response loads the dictionary into a new encoder, which costs time and memory in proportion to the dictionary's size. Keep dictionaries to the shared part of your pages, typically tens of kilobytes, rather than close to the 16 MB limit.

> [!note]
> Dynamic compression applies to every response that reaches it without a `Content-Encoding`, static files included. A static file that the static file module already compressed keeps its encoding. To serve static files as deltas, use [`precompressed_dictionaries`](#dictionary-deltas-rfc-9842).

`ferron doctor` reports a `compression_dictionary` inside `location <path>` whose pattern reaches outside `<path>`. Requests outside the location do not see the dictionary, and its URL may not be served. `ferron doctor` does not check that `dynamic_compressed` is on where `compression_dictionary` is set; without it the directive has no effect. Ferron refuses a configuration whose pattern is not supported. A dictionary file that is missing, unreadable, empty, or too large stops Ferron from loading the configuration, and `ferron doctor` reports it.

## Algorithm details

| Algorithm | `Content-Encoding` | Sidecar extension | ETag suffix                                       | Encoder settings                               |
| --------- | ------------------ | ----------------- | ------------------------------------------------- | ---------------------------------------------- |
| Zstandard | `zstd`             | `.zst`            | `-zstd`, `-dynamic-zstd` for dynamic responses     | Quality 4, window log 17, hash log 10          |
| Brotli    | `br`               | `.br`             | `-br`, `-dynamic-br` for dynamic responses         | Quality 4, window 17, block 18                 |
| gzip      | `gzip`             | `.gz`             | `-gzip`, `-dynamic-gzip` for dynamic responses     | Quality 4                                      |
| Deflate   | `deflate`          | `.deflate`        | `-deflate`, `-dynamic-deflate` for dynamic responses | Quality 4                                    |
| Zstandard with a dictionary | `dcz` | `.<hash>.dcz` | `-precompress-dcz-<hash>`, `-dynamic-dcz-<hash in hex>` for dynamic responses | Level 4 for dynamic responses; window covers the dictionary |
| Brotli with a dictionary | `dcb` | `.<hash>.dcb` | `-precompress-dcb-<hash>`, `-dynamic-dcb-<hash in hex>` for dynamic responses | Quality 4 for dynamic responses; window covers the dictionary |

## ETag handling

Ferron changes the ETag so each encoding has a distinct validator.

- Static files get a suffix, for example `W/"abc123-zstd"`.
- Pre-compressed sidecar files get their own ETag, derived from the sidecar metadata.
- Dynamic responses get a `-dynamic-` suffix, for example `W/"abc123-dynamic-zstd"`. The ETag is always weak, even when the backend sent a strong one: a strong ETag promises identical bytes, and compression on the fly can produce different bytes after an upgrade or a settings change.
- When a client revalidates a dynamic response, Ferron maps each compressed ETag in `If-None-Match` back to the backend's ETag before it forwards the request, so `W/"abc123-dynamic-zstd"` and `W/"abc123-dynamic-dcz-<hash in hex>"` reach the backend as `W/"abc123"`. If the backend answers `304 Not Modified`, Ferron puts the compressed ETag and the `Vary` header of a `200` response on it. When the client sent several of these ETags, the 304 names the one for the coding the request would get now. Other `If-None-Match` values reach the backend as sent.
- A dynamic response whose ETag is not a valid entity tag, such as `abc123` without quotes or `"release 1"` with a space, loses the ETag when it is compressed. Bytes from 0x80 up are valid in an ETag and are kept.
- Dictionary deltas get the coding and the dictionary hash, for example `W/"abc123-precompress-dcz-<hash in hex>"` for a static file and `W/"abc123-dynamic-dcz-<hash in hex>"` for a dynamic response.

With `If-None-Match`, Ferron checks both the base ETag and the compressed variant before it returns `304 Not Modified`. A dictionary delta has its own ETag, which names its coding and dictionary. When a request selects a delta, `If-None-Match` is compared with that ETag only: the delta's own ETag or `*` gives `304 Not Modified` (`412 Precondition Failed` for methods other than `GET` and `HEAD`), and the plain file's ETag or a tag for another dictionary or coding gets the full delta.

## Vary header

When compression is possible, based on file size and extension, Ferron adds `Accept-Encoding` to `Vary`. Caches then keep separate variants for each client encoding. With `precompressed_dictionaries`, Ferron also adds `Available-Dictionary`, as RFC 9842 section 6.2 requires, and `Sec-Fetch-Mode` and `Sec-Fetch-Site`, because the fetch metadata check reads them. A shared cache then cannot give a delta to a request that Ferron would have refused one. `compression_dictionary` adds the same three names, and `Origin`, to responses on paths its pattern matches, over HTTPS, whichever coding Ferron picks, identity included. `Origin` is there because the check for a cross-origin `cors` request compares it with the response's `Access-Control-Allow-Origin`.

## Compression dictionaries (RFC 9842)

[RFC 9842](https://www.rfc-editor.org/rfc/rfc9842) lets a client reuse an earlier response as a compression dictionary. The server then sends a later response as a delta against it. The delta uses the `dcb` (Brotli) or `dcz` (Zstandard) content coding. Clients use dictionaries only over HTTPS (RFC 9842 section 8), so serve the site over HTTPS.

### Dictionary-compressed responses from a backend

This section covers `dcb` and `dcz` responses that a proxied backend creates. Ferron passes them through:

- `proxy` forwards a `dcb` or `dcz` response to the client unchanged.
- `dynamic_compressed` skips any response that already has a `Content-Encoding` header, so it doesn't compress a delta again.
- `cache` adds each request header named in the response's `Vary` header to the cache key. A response with `Vary: Accept-Encoding, Available-Dictionary` is served from the cache only when the request sends the same `Available-Dictionary` hash.

> [!warning]
> Ferron doesn't add `Available-Dictionary` to the `Vary` header of a delta it passes through from a backend. If the backend omits it, the cache can serve a delta to a client that lacks the matching dictionary, and that client can't decode the response.

If you can't fix the backend, add `Available-Dictionary` to the cache key with the [`vary` cache directive](/docs/configuration/content/cache):

```ferron
example.com {
    cache {
        vary Available-Dictionary
    }
}
```

With `dynamic_compressed`, Ferron adds `Accept-Encoding` to `Vary` whenever it chooses a coding from `Accept-Encoding`, including when that choice is no compression, unless `Vary` already names it or is `*`.

## Browser compatibility

Ferron handles browsers with known compression bugs:

- Netscape 4.x, other than IE: compression is disabled for `text/html`.
- w3m/0.5.x: HTML compression is disabled.
- IE posing as Netscape 4.x: compression stays enabled. An `MSIE` user agent marks this case as safe.

## Observability

### Access log fields

| Field                                | Type   | Description                                                                          |
| ------------------------------------ | ------ | ------------------------------------------------------------------------------------ |
| `ferron.compression.algorithm`       | string | `gzip`, `br`, `deflate`, `zstd`, `dcz`, `dcb`, or `identity`.                        |
| `ferron.compression.dictionary_hash` | string | `Available-Dictionary` hash in hex, when a request on a dictionary path offered a valid one. |
| `ferron.compression.dictionary_skip` | string | Why a request on a dictionary path that sent `Available-Dictionary` got no `dcz` or `dcb`. See below. |

### Trace spans

The dynamic compression stage sets these attributes on its `ferron.stage.dynamic_compression` span.

| Attribute                          | Type   | Description                                                 |
| ---------------------------------- | ------ | ----------------------------------------------------------- |
| `ferron.compression.algorithm`     | string | `gzip`, `br`, `deflate`, `zstd`, `dcz`, `dcb`, or `identity`. |
| `ferron.compression.precompressed` | bool   | Whether Ferron served a precompressed file variant.          |
| `ferron.compression.dictionary_hash` | string | Offered dictionary hash in hex.                            |
| `ferron.compression.dictionary_skip` | string | Why a request that offered a dictionary got no `dcz` or `dcb`. |

`ferron.compression.dictionary_skip` takes one of these values:

| Value                   | Meaning                                                                                       |
| ----------------------- | --------------------------------------------------------------------------------------------- |
| `malformed`             | `Available-Dictionary` is repeated, or is not a SHA-256 hash in structured-field form.         |
| `encoding_not_accepted` | `Accept-Encoding` lists neither `dcz` nor `dcb` with a weight above 0.                         |
| `unknown_dictionary`    | The hash is not one of the dictionaries whose pattern matches the path.                         |
| `cross_origin`          | The fetch metadata check in RFC 9842 section 9.3.3 refused the request.                         |

A request over plain HTTP gets no dictionary handling, so nothing is logged for it.
