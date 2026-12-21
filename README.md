# Transport Layer Security (TLS)

This repository is an extension of the golang standard library [crypto/tls](https://pkg.go.dev/crypto/tls)

## Install

```shell
go get gitlab.com/go-extension/tls
```

## Features

- Counter with CBC-MAC (CCM) Cipher Suite (RFC 3610)
- ARIA Cipher Suite (RFC 6209)
- Camellia Cipher Suite (RFC 6367)
- Kernel TLS (KTLS)
- Encrypt-then-MAC (RFC 7366)
- Record Size Limit (RFC 8449)
- X448 Key Exchange (RFC 8422)
- GREASE (RFC 8701)
- TLS 1.3 0-RTT (Early Data)
- TLS 1.3 AEGIS Cipher Suite (draft-denis-tls-aegis-07)
- TLS 1.3 SM4 Cipher Suite, CurveSM2 Key Exchange (RFC 8998)
- TLS 1.3 FFDHE Key Exchange (RFC 7919)
- TLS 1.3 Hybrid Kyber Key Exchange (Kyber 768)
- TLS 1.3 Pure ML-KEM Key Exchange (ML-KEM 512/768/1024)
- TLS 1.3 Hybrid ML-KEM Key Exchange
- TLS 1.3 Delegated Credential (RFC 9345)
- TLS 1.3 Compressed Certificate (RFC 8879)
- TLS 1.3 Application-Layer Protocol Settings (ALPS)
- Custom TLS Extension
- Latest SSLKEYLOGFILE specification (RFC 9850)
- Custom fingerprint for Client via [tlsfinger](https://gitlab.com/go-extension/tlsfinger)
- Custom fingerprint for Server

## Credits

- [uTLS](https://github.com/refraction-networking/utls)
- [Cloudflare tls-tris](https://github.com/cloudflare/tls-tris)
- [Cloudflare Golang](https://github.com/cloudflare/go)
- [goktls](https://github.com/secure-for-ai/goktls/)
