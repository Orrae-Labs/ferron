---
title: "Configuration: security and TLS"
description: "Certificate and key files, post-quantum key exchange, cipher suites, TLS versions, and client certificate authentication (mTLS)."
---

TLS options live in a `tls { ... }` block and apply to every provider: `manual`, `acme`, `http`, and `local`. Ferron uses safe defaults when you omit a setting.

## Certificate and key

| Directive | Value     | Description                                                       |
| --------- | --------- | ----------------------------------------------------------------- |
| `cert`    | `<path>`  | PEM certificate chain. Leaf certificate first, then intermediates. |
| `key`     | `<path>`  | PEM private key.                                                  |

The `manual` provider requires both directives. Ferron must read both files, and the certificate and key must match. A mismatch makes every TLS handshake fail. Both paths accept environment variable interpolation.

```ferron
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
    }
}
```

## Post-quantum key exchange

Ferron uses post-quantum key exchange on every TLS connection: connections that clients make to Ferron, and connections that Ferron makes to other servers (reverse proxy backends, ACME servers, OCSP responders, OpenTelemetry collectors, forward authentication, cache purge targets and health checks). Each handshake uses ML-KEM, the key encapsulation mechanism standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), alone or combined with a classical curve. Classical-only key exchange (`x25519`, `secp256r1`, `secp384r1`) is never offered or accepted, and there is no directive that turns it back on.

The ML-KEM groups exist only in TLS 1.3, so Ferron negotiates TLS 1.3 only.

> [!warning]
> A client or server without ML-KEM support cannot connect to Ferron, and Ferron cannot connect to it. Current Chrome, Edge, Firefox and Safari releases support `x25519mlkem768`. So do OpenSSL 3.5 and later, Go 1.24 and later, and rustls with the aws-lc-rs provider. Older clients, monitoring probes and backends fail the handshake. Check each backend, ACME server and collector that Ferron connects to before you upgrade.

Post-quantum key exchange protects recorded traffic from later decryption by a quantum computer ("harvest now, decrypt later"). NIST IR 8547 names key establishment as the first part of TLS to migrate. Certificates and handshake signatures still use RSA, ECDSA or Ed25519 unless you issue post-quantum certificates; see `cert_algo` in [ACME](/docs/configuration/security/acme).

### Key exchange groups

`ecdh_curve <group>` adds one key exchange group to the allowed list, in priority order. Repeat the directive to add more groups. When you omit it, Ferron uses all of these groups in the order shown.

| Group                | Type                        | Notes                                                    |
| -------------------- | --------------------------- | -------------------------------------------------------- |
| `x25519mlkem768`     | Hybrid (X25519 + ML-KEM-768) | Offered by current browsers; Ferron's first choice       |
| `secp256r1mlkem768`  | Hybrid (P-256 + ML-KEM-768)  | Hybrid with a NIST curve                                 |
| `secp384r1mlkem1024` | Hybrid (P-384 + ML-KEM-1024) | Highest security level                                   |
| `mlkem1024`          | ML-KEM-1024                 | Post-quantum only, no classical component                |
| `mlkem768`           | ML-KEM-768                  | Post-quantum only, no classical component                |

Any other value, including `x25519`, `secp256r1` and `secp384r1`, is a configuration error.

```ferron
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
        ecdh_curve secp384r1mlkem1024
        ecdh_curve mlkem1024
    }
}
```

## Cipher suites

`cipher_suite <suite>` adds one TLS 1.3 suite to the allowed list. Repeat the directive to add more suites. When you omit it, all three suites below are allowed.

```ferron
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
        cipher_suite TLS_AES_256_GCM_SHA384
        cipher_suite TLS_AES_128_GCM_SHA256
    }
}
```

| Suite                          | Notes                               |
| ------------------------------ | ----------------------------------- |
| `TLS_AES_128_GCM_SHA256`       | Default in most deployments         |
| `TLS_AES_256_GCM_SHA384`       | Stronger encryption                 |
| `TLS_CHACHA20_POLY1305_SHA256` | Software-optimized, good for mobile |

TLS 1.2 suites such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` are a configuration error.

## TLS protocol versions

| Directive     | Values    | Default   |
| ------------- | --------- | --------- |
| `min_version` | `TLSv1.3` | `TLSv1.3` |
| `max_version` | `TLSv1.3` | `TLSv1.3` |

Ferron negotiates TLS 1.3 only, because the post-quantum key exchange groups exist only in TLS 1.3. Both directives still accept `TLSv1.3`, so existing configurations that set it keep working. `TLSv1.2` is a configuration error.

## Client certificate authentication (mTLS)

| Directive              | Value                          | Default  | Description                                                  |
| ---------------------- | ------------------------------ | -------- | ------------------------------------------------------------ |
| `client_auth`          | `[bool]`                       | `false`  | Turn client certificate authentication on or off.            |
| `client_auth_required` | `[bool]`                       | `true`   | Require a valid client certificate when mTLS is enabled.      |
| `client_auth_ca`       | path, `system`, or `webpki`    | `webpki` | Source of trusted CA certificates for client verification.   |

`client_auth_ca` accepts these values:

- A file path loads the CA certificates in that PEM file.
- `system` uses the OS root store. It requires the `native-certs` feature.
- `webpki` uses the Mozilla root bundle.

```ferron
api.example.com {
    tls {
        provider manual
        cert /etc/ssl/api.example.com/cert.pem
        key /etc/ssl/api.example.com/key.pem

        min_version TLSv1.3
        max_version TLSv1.3

        cipher_suite TLS_AES_256_GCM_SHA384
        cipher_suite TLS_CHACHA20_POLY1305_SHA256

        ecdh_curve x25519mlkem768
        ecdh_curve secp256r1mlkem768

        client_auth
        client_auth_ca /etc/ssl/internal-ca/ca-bundle.pem
    }
}
```

Client certificate verification uses the same trust model as server-side TLS. The client chain must validate against the configured CA roots.

A `client_auth_ca` file can hold multiple CA certificates. Ferron loads all of them into the trust store.

The `system` trust store includes every OS-trusted root CA. Use it only when you want to accept client certificates from any publicly trusted CA, which is rarely right for mTLS. For internal mTLS, use a private CA and point `client_auth_ca` at the CA bundle file.

> [!tip]
> If client certificate handshakes fail:
>
> - Verify that the client certificate chain validates against the CA in `client_auth_ca`.
> - Check that the CA certificate file is valid PEM and has not expired.
> - With `client_auth_ca system`, check that the OS trusts the issuing CA.

## Metrics

| Metric                             | Type  | Attributes                                                                        | Description                                  |
| ---------------------------------- | ----- | --------------------------------------------------------------------------------- | -------------------------------------------- |
| `ferron.tls.certificate_not_after` | Gauge | `ferron.host`, `ferron.tls.provider` (provider name), `crypto.certificate.serial_number` | Certificate `notAfter` as Unix epoch seconds |

## See also

- [ACME automatic TLS](/docs/configuration/security/acme)
- [TLS session ticket keys](/docs/configuration/security/session-tickets)
- [OCSP stapling](/docs/configuration/security/ocsp)

## Best practices

`ferron doctor` reports the following best-practice checks for directives on this page.

- `client_auth` with public trust store: Using `system` or `webpki` roots for mTLS client authentication trusts any certificate from the public PKI. Use a private CA bundle file for mTLS instead.
- `client_auth_required false`: This setting allows unauthenticated connections. If possible, deny unauthenticated connections for better access control.
- `ocsp` disabled: OCSP stapling improves TLS privacy, performance, and revocation behavior. Keep it enabled.
- `ticket_keys` without `auto_rotate`: Session ticket keys should rotate automatically in production to limit the impact of key compromise.
- `ticket_keys.max_keys` outside 2-5: The optimal range keeps enough old keys for rotation without interruption and without excessive retention.
- `ticket_keys.rotation_interval` longer than 24h: Rotate session ticket keys every 12-24 hours in production.
