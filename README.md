# cert-manager Post-Quantum TLS & 47-Day ACME Wire-Budget Benchmark

Reproducible OpenSSL 3.5+ / 4.1+ wire-size benchmark and reference Kubernetes manifests accompanying the engineering guide:

- **English:** [Kubernetes cert-manager for Post-Quantum TLS and 47-Day Certificates: ML-DSA, ACME Profiles, and ARI](https://www.alekseialeinikov.com/en/blog/topics/security/cert-manager-post-quantum-tls-47-day-acme-kubernetes)
- **Deutsch:** [Kubernetes cert-manager für Post-Quanten-TLS und 47-Tage-Zertifikate: ML-DSA, ACME-Profile und ARI](https://www.alekseialeinikov.com/de/blog/topics/security/cert-manager-post-quanten-tls-47-tage-acme-kubernetes)

## What `benchmark.py` Measures

For each certificate chain configured in `config.json` (`RSA-2048`, `ECDSA P-256`, `ECDSA P-384`, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`), the script builds a 3-tier hierarchy (Root CA → Intermediate CA → Leaf with SANs and CRL DP), runs a live local TLS 1.3 handshake (`openssl s_server` ↔ TCP byte-counting proxy ↔ `openssl s_client`) across 4 iterations (taking the median of the last 3), and reports:

1. DER chain size (leaf + intermediate) sent in the TLS 1.3 `Certificate` message
2. Kubernetes `Secret` `tls.crt` PEM size and `tls.key` PEM size (`seed-only` PKCS#8 vs OpenSSL default `seed + expanded`)
3. Exact wire bytes client → server and server → client
4. TCP segment count (`1,460 B` MSS) and whether the server flight fits inside the `14,600 B` (`10 × MSS`) TCP initial congestion window (`initcwnd`)

## Requirements

- OpenSSL `3.5+` (verified with OpenSSL `4.1.1`)
- Python `3.9+` (standard library only, zero external packages)

## Run

```bash
python3 benchmark.py
python3 benchmark.py --json
```

## Reference Kubernetes Manifests (`manifests/`)

- `manifests/acme-shortlived-ari.yaml` — `cert-manager` `v1.22+` `ClusterIssuer` for Let's Encrypt `tlsserver` (45-day) and `shortlived` (160-hour) ACME profiles with `renewalInformationSource: ARI`, per-solver DNS-01 `nameservers`, and `renewBeforePercentage`.
- `manifests/mldsa-private-canary.yaml` — parallel canary `SelfSigned` → `ML-DSA-44` Root CA → `CA` Issuer → workload `Certificate` (`MLDSAPrivateKeys=true`).
- `manifests/prometheus-alerts.yaml` — lifespan-relative `PrometheusRule` alerts using `certmanager_certificate_renewal_timestamp_seconds` that scale cleanly from 200-day to 45-day and 160-hour certificates.
