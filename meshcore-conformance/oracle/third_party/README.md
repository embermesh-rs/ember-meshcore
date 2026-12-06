# Vendored third-party sources for the oracle

## rweather Crypto 0.4.0 (`rweather-crypto/`)

The real library that upstream MeshCore links on every Arduino target (`platformio.ini:24`,
`rweather/Crypto @ ^0.4.0`; `meshcore/library.json` has the same pin). Not the mock `SHA256.h` / `AES.h`
from `meshcore/test/mocks`.

| | |
|---|---|
| Source | https://github.com/rweather/arduinolibs , directory `libraries/Crypto` |
| Version | 0.4.0 (`library.json`) |
| Commit | `61e84b220fc8dfe83c2e04716d0fa88cfaddadf6` ("Bump library verison to 0.4.0", 2022-03-20) |
| Tree hash of `libraries/Crypto` at that commit | `337ec1b6b262e72f7d7aee51d9e5fbf813b7fb28` |
| sha256 of `git archive --format=tar 61e84b22 libraries/Crypto libraries/LICENSE.txt` | `14bf5ae15998793c9cfdc5533d8f1833c03353e3ccfca8264655365c85d16334` |
| sha256 of every vendored file | `rweather-crypto/SHA256SUMS` (itself: `75f7db4c2cef0720185835d693650cdff7e307959cabf1b42fd1ce73d022bc49`) |
| License | MIT; text in `rweather-crypto/LICENSE.txt` (that is `libraries/LICENSE.txt` of the repository, which covers all libraries; each source file also carries its own MIT header) |

Layout: the repository's `libraries/Crypto/` is `rweather-crypto/Crypto/` and `libraries/LICENSE.txt` is
`rweather-crypto/LICENSE.txt`. The `examples/` directory was dropped; no source file was edited.

Why this commit: it is the release bump to 0.4.0. The repository's `HEAD` (`37a76b8f`, 2024-05) still reports
0.4.0 but differs from this commit only in `RNG.cpp`, `RNG.h` (AVR/STM32 entropy code) and a comment in
`Poly1305.cpp`; none of those are used by the oracle. The PlatformIO registry package for 0.4.0 was not
downloaded (PlatformIO is not installed), so "equals the registry artefact" is not verified; the sources
that matter here (`Ed25519.cpp`, `SHA256.cpp`, `SHA512.cpp`, `AES128.cpp`, `Curve25519.cpp`) are the same at
both commits.

Compiled by `build.rs`: `AES128 AESCommon BlockCipher Crypto Curve25519 BigNumberUtil Ed25519 Hash SHA256
SHA512`. `RNG.cpp` is not compiled (it needs Arduino timers/EEPROM); `src/rweather_rng_stub.cpp` provides the
global `RNG` object, whose `rand()` aborts. The oracle never reaches it (`Ed25519::verify`, SHA-256, SHA-512
and AES-128 do not use it).

FluxCore's `AesSiv.cpp` and `CryptoV2.cpp` (the `crypto_v2_flux` suite) use only `AES128` and `SHA256` of this
same copy (`AES.h`, `SHA256.h`, `resetHMAC` / `finalizeHMAC`); no second copy or pin is needed. FluxCore's own
tests build against the same library.

## densaugeo/base64 1.4.0 (`densaugeo-base64/`)

The base64 decoder upstream MeshCore uses for channel PSKs (`BaseChatMesh::addChannel`,
`#include <base64.hpp>`), pinned as `densaugeo/base64 @ ~1.4.0` in upstream `variants/*/platformio.ini`.
Downloaded for the conformance oracle.

| | |
|---|---|
| Source | https://github.com/Densaugeo/base64_arduino |
| Version | 1.4.0 (`library.properties`). The repository has **no 1.4.0 tag or GitHub release** (its newest tag is `1.3.0`); 1.4.0 is the release commit below, which is what satisfies `~1.4.0`. |
| Commit | `ac168f5fa2865de855384f6a2d61444ce7d92c27` ("1.4.0 - Now with const in function signatures", 2022-08-10). The only later commit (`574949c6`, 2024-10-02) changes the README CI badge. |
| Archive | `https://codeload.github.com/Densaugeo/base64_arduino/tar.gz/ac168f5fa2865de855384f6a2d61444ce7d92c27`, sha256 `acb182019e908a0d21c4a110d87a732da184daa793489a60871ed957c129b616` |
| sha256 of every vendored file | `densaugeo-base64/SHA256SUMS` (itself: `776fe21ac85c9818a8b84c8082e614ea394512b0de34c736d7cd00579e08a25e`) |
| License | MIT, `densaugeo-base64/LICENSE` |

Kept: `src/base64.hpp` (unmodified), `LICENSE`, `library.properties`. Dropped: tests (`catch*.cpp`, `catch.hpp`),
`Makefile`, CI files, `arduino-test/`, README. Nothing from the archive was executed; the header is only
compiled into the oracle (`oracle/src/b64_harness.cpp`), without `BASE64_URL` as upstream builds it.
The PlatformIO registry artefact was not downloaded, so "equals the registry package" is not verified.
