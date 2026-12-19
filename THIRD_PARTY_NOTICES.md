# Third-party notices

`github.com/malivvan/tunnel` itself is distributed under the MIT License; see
[LICENSE](LICENSE). The repository also embeds subsets of the following
third-party projects under `internal/`. Their copyright headers are retained in
the source files, and the corresponding license texts are included in
[licenses/](licenses/) and [internal/tls/dicttls/LICENSE](internal/tls/dicttls/LICENSE).

| Component | Location | Upstream project | License |
|-----------|----------|------------------|---------|
| Go standard library / `golang.org/x/crypto` subsets (ChaCha20, Poly1305, SHA-3, HKDF, cryptobyte, aliases) | `internal/crypto/` | The Go Authors and `golang.org/x/crypto` | BSD 3-Clause — see `licenses/crypto.LICENSE` |
| TLS implementation and ClientHello helpers | `internal/tls/` | Go Authors, Google Inc., uTLS Authors | MIT / BSD 3-Clause (per file headers) — see `licenses/tls.LICENSE` |
| Browser profile definitions | `internal/profiles/` | Embedded browser profile definitions | MIT — see `licenses/browser-profiles.LICENSE` |
| WebSocket implementation | `internal/websocket/` | Embedded WebSocket implementation derived from quic-go / Google, Inc. | MIT — see `licenses/websocket.LICENSE` |
| QUIC varint helpers | `internal/tls/internal/quicvarint/` | quic-go Authors | MIT — see `licenses/websocket.LICENSE` |
| minlz block compression codec | `internal/compress/` | [`minio/minlz`](https://github.com/minio/minlz) | Apache License 2.0 — see `licenses/minio-minlz.LICENSE` |
| TLS dictionary identifiers | `internal/tls/dicttls/` | uTLS `dicttls` | BSD 3-Clause — see `internal/tls/dicttls/LICENSE` |

## License texts

- [licenses/browser-profiles.LICENSE](licenses/browser-profiles.LICENSE) — MIT
- [licenses/crypto.LICENSE](licenses/crypto.LICENSE) — BSD 3-Clause
- [licenses/websocket.LICENSE](licenses/websocket.LICENSE) — MIT
- [licenses/tls.LICENSE](licenses/tls.LICENSE) — MIT
- [licenses/minio-minlz.LICENSE](licenses/minio-minlz.LICENSE) — Apache License 2.0
- [internal/tls/dicttls/LICENSE](internal/tls/dicttls/LICENSE) — BSD 3-Clause
