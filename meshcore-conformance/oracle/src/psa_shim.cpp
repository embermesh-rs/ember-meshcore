// Host model of the PSA Crypto subset (see zshim/psa/crypto.h), backed by rweather Crypto.
// Compiled WITHOUT the ZephCore -DSHA256 rename, so SHA256 / AES128 here are rweather's classes.
#include "../zshim/psa/crypto.h"
#include <AES.h>
#include <SHA256.h>
#include <string.h>

namespace {
struct Key {
  bool used;
  psa_key_attributes_t attr;
  uint8_t data[64];
  size_t len;
};
Key keys[16];
int live = 0;

Key *lookup(psa_key_id_t id) {
  if (id == 0 || id > 16 || !keys[id - 1].used) return nullptr;
  return &keys[id - 1];
}
struct MacOp {
  SHA256 sha;
  uint8_t key[64];
  size_t key_len;
};
}  // namespace

extern "C" {

int mcx_psa_live_keys(void) { return live; }

psa_status_t psa_import_key(const psa_key_attributes_t *attr, const uint8_t *data, size_t len, psa_key_id_t *key) {
  if (len > 64) return PSA_ERROR_NOT_SUPPORTED;
  if (attr->bits != 0 && attr->bits != len * 8) return PSA_ERROR_INVALID_ARGUMENT;
  for (int i = 0; i < 16; i++) {
    if (!keys[i].used) {
      keys[i].used = true;
      keys[i].attr = *attr;
      memcpy(keys[i].data, data, len);
      keys[i].len = len;
      *key = (psa_key_id_t)(i + 1);
      live++;
      return PSA_SUCCESS;
    }
  }
  return PSA_ERROR_INSUFFICIENT_MEMORY;
}

psa_status_t psa_destroy_key(psa_key_id_t id) {
  Key *k = lookup(id);
  if (!k) return PSA_ERROR_INVALID_HANDLE;
  memset(k, 0, sizeof *k);
  live--;
  return PSA_SUCCESS;
}

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *in, size_t in_len, uint8_t *hash,
                              size_t hash_size, size_t *hash_len) {
  if (alg != PSA_ALG_SHA_256) return PSA_ERROR_NOT_SUPPORTED;
  if (hash_size < 32) return PSA_ERROR_BUFFER_TOO_SMALL;
  SHA256 sha;
  sha.update(in, in_len);
  sha.finalize(hash, 32);
  *hash_len = 32;
  return PSA_SUCCESS;
}

psa_status_t psa_hash_setup(psa_hash_operation_t *op, psa_algorithm_t alg) {
  if (alg != PSA_ALG_SHA_256) return PSA_ERROR_NOT_SUPPORTED;
  if (op->impl) return PSA_ERROR_BAD_STATE;
  op->impl = new SHA256();
  return PSA_SUCCESS;
}
psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *in, size_t in_len) {
  if (!op->impl) return PSA_ERROR_BAD_STATE;
  static_cast<SHA256 *>(op->impl)->update(in, in_len);
  return PSA_SUCCESS;
}
psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *hash, size_t hash_size, size_t *hash_len) {
  if (!op->impl) return PSA_ERROR_BAD_STATE;
  if (hash_size < 32) return PSA_ERROR_BUFFER_TOO_SMALL;
  static_cast<SHA256 *>(op->impl)->finalize(hash, 32);
  *hash_len = 32;
  return psa_hash_abort(op);
}
psa_status_t psa_hash_abort(psa_hash_operation_t *op) {
  delete static_cast<SHA256 *>(op->impl);
  op->impl = nullptr;
  return PSA_SUCCESS;
}

static psa_status_t ecb(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len, uint8_t *out,
                        size_t out_size, size_t *out_len, bool enc) {
  Key *k = lookup(id);
  if (!k) return PSA_ERROR_INVALID_HANDLE;
  if (alg != PSA_ALG_ECB_NO_PADDING || k->attr.type != PSA_KEY_TYPE_AES) return PSA_ERROR_INVALID_ARGUMENT;
  if (k->len != 16) return PSA_ERROR_NOT_SUPPORTED;
  if (in_len % 16 != 0) return PSA_ERROR_INVALID_ARGUMENT;
  if (out_size < in_len) return PSA_ERROR_BUFFER_TOO_SMALL;
  AES128 aes;
  aes.setKey(k->data, 16);
  for (size_t i = 0; i < in_len; i += 16) {
    if (enc) aes.encryptBlock(out + i, in + i);
    else aes.decryptBlock(out + i, in + i);
  }
  *out_len = in_len;
  return PSA_SUCCESS;
}
psa_status_t psa_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t out_size, size_t *out_len) {
  return ecb(key, alg, in, in_len, out, out_size, out_len, true);
}
psa_status_t psa_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t out_size, size_t *out_len) {
  return ecb(key, alg, in, in_len, out, out_size, out_len, false);
}

psa_status_t psa_mac_sign_setup(psa_mac_operation_t *op, psa_key_id_t id, psa_algorithm_t alg) {
  Key *k = lookup(id);
  if (!k) return PSA_ERROR_INVALID_HANDLE;
  if (alg != PSA_ALG_HMAC(PSA_ALG_SHA_256) || k->attr.type != PSA_KEY_TYPE_HMAC) return PSA_ERROR_INVALID_ARGUMENT;
  if (op->impl) return PSA_ERROR_BAD_STATE;
  MacOp *m = new MacOp();
  memcpy(m->key, k->data, k->len);
  m->key_len = k->len;
  m->sha.resetHMAC(m->key, m->key_len);
  op->impl = m;
  return PSA_SUCCESS;
}
psa_status_t psa_mac_update(psa_mac_operation_t *op, const uint8_t *in, size_t in_len) {
  if (!op->impl) return PSA_ERROR_BAD_STATE;
  static_cast<MacOp *>(op->impl)->sha.update(in, in_len);
  return PSA_SUCCESS;
}
psa_status_t psa_mac_sign_finish(psa_mac_operation_t *op, uint8_t *mac, size_t mac_size, size_t *mac_len) {
  if (!op->impl) return PSA_ERROR_BAD_STATE;
  if (mac_size < 32) return PSA_ERROR_BUFFER_TOO_SMALL;
  MacOp *m = static_cast<MacOp *>(op->impl);
  m->sha.finalizeHMAC(m->key, m->key_len, mac, 32);
  *mac_len = 32;
  return psa_mac_abort(op);
}
psa_status_t psa_mac_abort(psa_mac_operation_t *op) {
  delete static_cast<MacOp *>(op->impl);
  op->impl = nullptr;
  return PSA_SUCCESS;
}
psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                             uint8_t *mac, size_t mac_size, size_t *mac_len) {
  psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
  psa_status_t s = psa_mac_sign_setup(&op, key, alg);
  if (s != PSA_SUCCESS) return s;
  psa_mac_update(&op, in, in_len);
  return psa_mac_sign_finish(&op, mac, mac_size, mac_len);
}

}  // extern "C"
