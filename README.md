# `syzygy-fips-acvp-go`

Apache-2.0 Go 1.24 Post-Quantum Cryptographic ACVP / KAT & Negative Boundary Harness covering **NIST FIPS 203 (`ML-KEM-1024`)**, **NIST FIPS 204 (`ML-DSA-87`)**, and **NIST FIPS 205 (`SLH-DSA-SHAKE-256s`)** with **OASIS SARIF 2.1.0** output and `SHA-512 || SHA3-512` report digests.

> **FIPS 140-3 CMVP Honesty Notice:** This pure-Go SDK uses Go 1.24 stdlib `crypto/mlkem` / `crypto/sha3` and `github.com/cloudflare/circl v1.6.4`. Pure-Go software packages are **not** NIST CMVP FIPS 140-3 validated cryptographic modules.

## Install

```bash
go get github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-go@v1.0.0
```

## CLI Usage

```bash
go run ./cmd/fips-acvp-go --format json
go run ./cmd/fips-acvp-go --format sarif
go test -race -v ./...
```

## Coverage

- **FIPS 203 (`ML-KEM-1024`):** Exact `1,568 B` encapsulation key / ciphertext & `32 B` shared secret round-trip, Fujisaki-Okamoto 1-bit ciphertext tamper implicit rejection, and FIPS 203 §7.2 `q = 3329` modulus-overflow & truncation rejection.
- **FIPS 204 (`ML-DSA-87`):** Exact `2,592 B` public key / `4,627 B` signature sign & verify, 1-bit message & signature tamper rejection, and FIPS 204 §5.2 context-string domain separation.
- **FIPS 205 (`SLH-DSA-SHAKE-256s`):** Exact `64 B` public key / `29,792 B` stateless hash-based signature sign & verify + 1-bit message/signature/context tamper rejection.

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) · [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial).
