# Security Vulnerability Audit Report — go-jose

**Date:** 2026-03-28
**Scope:** Full codebase review of `github.com/go-jose/go-jose/v4`
**Auditor:** Automated static analysis

---

## Executive Summary

go-jose is a well-maintained JOSE/JWT library with **no critical exploitable vulnerabilities**. The library demonstrates strong security practices including algorithm allowlisting, constant-time comparisons, and decompression bomb protection. However, several areas of concern were identified ranging from legacy algorithm support to potential denial-of-service vectors in the custom JSON parser.

**Overall Security Posture: STRONG**

---

## Findings

### HIGH — No JSON Recursion Depth Limit (DoS)

**Files:** `json/decode.go` (array: lines 500-561, object: lines 567-750)
**Severity:** HIGH
**Type:** Denial of Service

The custom JSON decoder (forked from Go 1.6 stdlib) has no maximum nesting depth for objects/arrays. An attacker can craft deeply nested JSON like `{"a":{"b":{"c":...}}}` to cause stack overflow or excessive memory consumption.

**Impact:** Denial of service when parsing untrusted JWS/JWE/JWK input.
**Recommendation:** Add a recursion depth counter (e.g., max 10,000 levels) in the JSON decode path.

---

### HIGH — Unbounded JSON Array/Slice Growth (DoS)

**File:** `json/decode.go:512-526`
**Severity:** HIGH
**Type:** Denial of Service

The JSON array decoder uses a standard 1.5x slice growth algorithm with no absolute maximum capacity check. Maliciously crafted JSON arrays can force unbounded memory allocation.

**Impact:** Memory exhaustion when parsing untrusted input.
**Recommendation:** Add an absolute maximum size check on slice allocations.

---

### MEDIUM — `DeriveECDHES()` Uses `panic()` Instead of Error Returns

**File:** `cipher/ecdh_es.go:31-33, 44-45`
**Severity:** MEDIUM
**Type:** Denial of Service

```go
if size > 1<<16 {
    panic("ECDH-ES output size too large...")
}
if !priv.PublicKey.Curve.IsOnCurve(pub.X, pub.Y) {
    panic("public key not on same curve as private key")
}
```

Using `panic()` for input validation means invalid inputs crash the process rather than returning recoverable errors.

**Impact:** Application crash if invalid parameters reach this function.
**Recommendation:** Replace `panic()` calls with error returns.

---

### MEDIUM — `getPbkdf2Params()` Panics on Invalid Algorithm

**File:** `symmetric.go:149`
**Severity:** MEDIUM
**Type:** Denial of Service

```go
default:
    panic("invalid algorithm")
```

**Impact:** Application crash if an unvalidated algorithm reaches this function.
**Recommendation:** Return an error instead of panicking.

---

### MEDIUM — Integer Truncation in `lengthPrefixed()`

**File:** `cipher/ecdh_es.go:81-86`
**Severity:** MEDIUM
**Type:** Cryptographic Weakness

```go
func lengthPrefixed(data []byte) []byte {
    out := make([]byte, len(data)+4)
    binary.BigEndian.PutUint32(out, uint32(len(data)))  // truncation if >4GB
    copy(out[4:], data)
    return out
}
```

Casting `len(data)` to `uint32` silently truncates if data exceeds 4GB, leading to incorrect KDF output. This is reachable through user-controlled APU/APV parameters in ECDH-ES operations.

**Impact:** Incorrect key derivation with very large inputs.
**Recommendation:** Add a size validation check before the uint32 cast.

---

### MEDIUM — SHA-1 Used in RSA-OAEP (Legacy Algorithm)

**File:** `asymmetric.go:200, 253`
**Severity:** MEDIUM
**Type:** Weak Cryptographic Algorithm

```go
rsa.EncryptOAEP(sha1.New(), RandReader, ctx.publicKey, cek, []byte{})
rsa.DecryptOAEP(sha1.New(), rand.Reader, ctx.privateKey, jek, []byte{})
```

The `RSA_OAEP` algorithm uses SHA-1 as its hash function. While SHA-1 in OAEP is less critical than in signatures, SHA-256 (`RSA_OAEP_256`) is preferred.

**Impact:** Reduced security margin for RSA-OAEP operations.
**Recommendation:** Document preference for `RSA_OAEP_256` over `RSA_OAEP`. Consider deprecation warnings.

---

### MEDIUM — RSA-PKCS1v1.5 Support (Padding Oracle Risk)

**File:** `asymmetric.go:197-198, 219-250`
**Severity:** MEDIUM (well-mitigated)
**Type:** Weak Key Encryption Algorithm

RSA-PKCS1v1.5 (`RSA1_5`) is inherently vulnerable to padding oracle attacks. The implementation properly applies RFC 3218 countermeasures:
- Generates a random CEK before decryption
- Uses `DecryptPKCS1v15SessionKey` which is designed to be constant-time
- Deliberately ignores decryption errors

**Impact:** Low due to proper mitigations, but the algorithm should be avoided when possible.
**Recommendation:** Document as deprecated; prefer RSA-OAEP variants.

---

### MEDIUM — Base64 Decoding Without Size Limits

**Files:** `jws.go:388-402`, `jwe.go:306-339`
**Severity:** MEDIUM
**Type:** Denial of Service

Base64-encoded payloads are decoded without verifying the decoded size before allocation. Large base64 payloads can cause significant memory allocation.

**Impact:** Memory exhaustion with very large payloads.
**Recommendation:** Add maximum size validation before base64 decoding.

---

### LOW — SHA-1 Certificate Thumbprints

**File:** `jwk.go:66, 98, 159, 281-299, 328`
**Severity:** LOW
**Type:** Weak Hash Function

SHA-1 thumbprints (`x5t`) are supported per RFC 7517. SHA-256 thumbprints (`x5t#S256`) are also available.

**Impact:** Minimal — thumbprints are identifiers, not used for security-critical verification.
**Recommendation:** Prefer SHA-256 thumbprints (`x5t#S256`) in new implementations.

---

### LOW — Potential Integer Overflow in CBC-HMAC Buffer Operations

**File:** `cipher/cbc_hmac.go:85, 94, 139, 171`
**Severity:** LOW
**Type:** Integer Overflow

Buffer allocations use `uint64` casts which prevent overflow on 64-bit systems but could theoretically overflow on 32-bit systems or with extremely large inputs.

**Impact:** Unlikely in practice due to Go's memory limits.
**Recommendation:** Add explicit overflow checks for defense-in-depth.

---

## Positive Security Findings

| Area | Status | Location |
|------|--------|----------|
| Constant-time MAC comparison | SECURE | `symmetric.go:482`, `cipher/cbc_hmac.go:109`, `cipher/key_wrap.go:99` |
| Cryptographic RNG | SECURE | `crypto/rand` used exclusively (`symmetric.go:38`) |
| PBKDF2 iteration count | SECURE | 600,000 default, 1,000,000 max (`symmetric.go:52, 425`) |
| Algorithm allowlist enforcement | SECURE | Required in `ParseSigned()`, `ParseEncrypted()`, JWT parsing |
| Decompression bomb protection | SECURE | 250KB / 10x limit (`encoding.go:101-122`) |
| EC curve validation | SECURE | `IsOnCurve()` checks (`asymmetric.go:144, 430`, `jwk.go:554, 749`) |
| HMAC key size validation | SECURE | Minimum key sizes enforced (`symmetric.go:499-515`) |
| Embedded JWK public-key-only check | SECURE | `jws.go:298-302, 348-352` |
| Unprotected nonce rejection | SECURE | `jws.go:252-254, 317-319` |
| Critical header validation | SECURE | `shared.go:172-175, 361-376` |
| P2C DoS protection | SECURE | Upper limit of 1,000,000 (`symmetric.go:425`) |
| No hardcoded secrets | SECURE | Full codebase scan — none found |
| No external dependencies | SECURE | Zero third-party Go modules |
| RSA-PKCS1v15 padding oracle mitigation | SECURE | RFC 3218 countermeasures (`asymmetric.go:244-248`) |

---

## Secret Scanning

GitHub Advanced Security secret scanning is not enabled on this repository. Manual inspection found **no hardcoded secrets, API keys, or credentials** in the source code. Test files use synthetic/example data only.

---

## Recommendations Summary

| Priority | Action |
|----------|--------|
| 1 | Add JSON nesting depth limit in `json/decode.go` |
| 2 | Add absolute size limits on JSON array/slice growth |
| 3 | Replace `panic()` calls with error returns in `cipher/ecdh_es.go` and `symmetric.go` |
| 4 | Add size validation in `lengthPrefixed()` before `uint32` cast |
| 5 | Add maximum size validation before base64 decoding |
| 6 | Document deprecation of `RSA1_5` and preference for `RSA_OAEP_256` over `RSA_OAEP` |
| 7 | Enable GitHub Advanced Security for automated secret scanning |
