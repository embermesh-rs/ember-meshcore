// Upstream channel-PSK base64 decoding (P3): densaugeo/base64 1.4.0 `base64.hpp`, vendored unmodified in
// oracle/third_party/densaugeo-base64, built as upstream builds it (no BASE64_URL). The call is the one in
// BaseChatMesh::addChannel: decode_base64(psk, strlen(psk), secret).
#include <string.h>
#include <stdint.h>
#include <base64.hpp>
#include "mcx.h"

// `psk` must be NUL-terminated (bytes after an embedded NUL are ignored, as strlen() does). `out` must hold
// the decoded length, at most strlen(psk) bytes. Returns decode_base64()'s length.
extern "C" unsigned mcx_up_base64_decode_psk(const char *psk, uint8_t *out) {
  return decode_base64((unsigned char *)psk, (unsigned)strlen(psk), out);
}
