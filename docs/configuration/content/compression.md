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

## Algorithm details

| Algorithm | `Content-Encoding` | Sidecar extension | ETag suffix                                       | Encoder settings                               |
| --------- | ------------------ | ----------------- | ------------------------------------------------- | ---------------------------------------------- |
| Zstandard | `zstd`             | `.zst`            | `-zstd`, `-dynamic-zstd` for dynamic responses     | Quality 4, window log 17, hash log 10          |
| Brotli    | `br`               | `.br`             | `-br`, `-dynamic-br` for dynamic responses         | Quality 4, window 17, block 18                 |
| gzip      | `gzip`             | `.gz`             | `-gzip`, `-dynamic-gzip` for dynamic responses     | Quality 4                                      |
| Deflate   | `deflate`          | `.deflate`        | `-deflate`, `-dynamic-deflate` for dynamic responses | Quality 4                                    |

## ETag handling

Ferron changes the ETag so each encoding has a distinct validator.

- Static files get a suffix, for example `W/"abc123-zstd"`.
- Pre-compressed sidecar files get their own ETag, derived from the sidecar metadata.
- Dynamic responses get a `-dynamic-` suffix, for example `W/"abc123-dynamic-zstd"`. The ETag is always weak, even when the backend sent a strong one: a strong ETag promises identical bytes, and compression on the fly can produce different bytes after an upgrade or a settings change.
- When a client revalidates a dynamic response, Ferron maps each compressed ETag in `If-None-Match` back to the backend's ETag before it forwards the request, so `W/"abc123-dynamic-zstd"` reaches the backend as `W/"abc123"`. If the backend answers `304 Not Modified`, Ferron puts the compressed ETag and `Vary: Accept-Encoding` on it. Other `If-None-Match` values reach the backend as sent.
- A dynamic response whose ETag is not a valid entity tag, such as `abc123` without quotes or `"release 1"` with a space, loses the ETag when it is compressed. Bytes from 0x80 up are valid in an ETag and are kept.
- Dictionary deltas get the coding and the dictionary hash, for example `W/"abc123-precompress-dcz-<hash in hex>"`.

With `If-None-Match`, Ferron checks both the base ETag and the compressed variant before it returns `304 Not Modified`. A dictionary delta has its own ETag, which names its coding and dictionary. When a request selects a delta, `If-None-Match` is compared with that ETag only: the delta's own ETag or `*` gives `304 Not Modified` (`412 Precondition Failed` for methods other than `GET` and `HEAD`), and the plain file's ETag or a tag for another dictionary or coding gets the full delta.

## Vary header

When compression is possible, based on file size and extension, Ferron adds `Accept-Encoding` to `Vary`. Caches then keep separate variants for each client encoding. With `precompressed_dictionaries`, Ferron also adds `Available-Dictionary`, as RFC 9842 section 6.2 requires, and `Sec-Fetch-Mode` and `Sec-Fetch-Site`, because the fetch metadata check reads them. A shared cache then cannot give a delta to a request that Ferron would have refused one.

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

| Field                          | Type   | Description                                                            |
| ------------------------------ | ------ | ---------------------------------------------------------------------- |
| `ferron.compression.algorithm` | string | `gzip`, `br`, `deflate`, `zstd`, or `identity`.                         |

### Trace spans

The dynamic compression stage sets these attributes on its `ferron.stage.dynamic_compression` span.

| Attribute                          | Type   | Description                                                 |
| ---------------------------------- | ------ | ----------------------------------------------------------- |
| `ferron.compression.algorithm`     | string | `gzip`, `br`, `deflate`, `zstd`, or `identity`.              |
| `ferron.compression.precompressed` | bool   | Whether Ferron served a precompressed file variant.          |
