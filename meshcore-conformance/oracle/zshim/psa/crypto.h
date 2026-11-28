/*
 * Host model of the PSA Crypto API subset ZephCore uses (src/Utils.cpp, helpers/compat/SHA256.cpp).
 * NOT Zephyr/mbedTLS: the operations are backed by the vendored rweather Crypto 0.4.0 (SHA256, AES128)
 * in psa_shim.cpp. What this lets the oracle test is ZephCore's own code around PSA (padding, MAC
 * truncation and compare, length checks, the HMAC wrapper), with the primitive replaced by a known-good
 * one. Semantics follow the PSA Crypto 1.x specification for the calls used:
 *   - psa_cipher_encrypt/decrypt with PSA_ALG_ECB_NO_PADDING: input length must be a multiple of 16
 *     (PSA_ERROR_INVALID_ARGUMENT otherwise); 0 bytes in -> PSA_SUCCESS, 0 bytes out.
 *   - AES key bits must be 128 here (ZephCore only imports 16-byte keys); other sizes ->
 *     PSA_ERROR_NOT_SUPPORTED.
 *   - HMAC keys of any length; psa_mac_compute / sign_finish write the full 32-byte tag.
 */
#ifndef MCX_PSA_CRYPTO_H
#define MCX_PSA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_algorithm_t;
typedef uint16_t psa_key_type_t;
typedef uint32_t psa_key_usage_t;

#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_ERROR_GENERIC_ERROR ((psa_status_t)-132)
#define PSA_ERROR_NOT_SUPPORTED ((psa_status_t)-134)
#define PSA_ERROR_INVALID_ARGUMENT ((psa_status_t)-135)
#define PSA_ERROR_BAD_STATE ((psa_status_t)-137)
#define PSA_ERROR_BUFFER_TOO_SMALL ((psa_status_t)-138)
#define PSA_ERROR_INSUFFICIENT_MEMORY ((psa_status_t)-141)
#define PSA_ERROR_INVALID_HANDLE ((psa_status_t)-136)

#define PSA_KEY_ID_NULL ((psa_key_id_t)0)

#define PSA_KEY_TYPE_AES ((psa_key_type_t)0x2400)
#define PSA_KEY_TYPE_HMAC ((psa_key_type_t)0x1100)

#define PSA_KEY_USAGE_ENCRYPT ((psa_key_usage_t)0x00000100)
#define PSA_KEY_USAGE_DECRYPT ((psa_key_usage_t)0x00000200)
#define PSA_KEY_USAGE_SIGN_MESSAGE ((psa_key_usage_t)0x00000400)

#define PSA_ALG_SHA_256 ((psa_algorithm_t)0x02000009)
#define PSA_ALG_HMAC(h) ((psa_algorithm_t)(0x03800000 | ((h)&0xff)))
#define PSA_ALG_ECB_NO_PADDING ((psa_algorithm_t)0x04404400)

typedef struct psa_key_attributes_s {
  psa_key_type_t type;
  size_t bits;
  psa_key_usage_t usage;
  psa_algorithm_t alg;
} psa_key_attributes_t;
#define PSA_KEY_ATTRIBUTES_INIT {0, 0, 0, 0}

static inline void psa_set_key_type(psa_key_attributes_t *a, psa_key_type_t t) { a->type = t; }
static inline void psa_set_key_bits(psa_key_attributes_t *a, size_t b) { a->bits = b; }
static inline void psa_set_key_usage_flags(psa_key_attributes_t *a, psa_key_usage_t u) { a->usage = u; }
static inline void psa_set_key_algorithm(psa_key_attributes_t *a, psa_algorithm_t g) { a->alg = g; }

typedef struct psa_hash_operation_s { void *impl; } psa_hash_operation_t;
#define PSA_HASH_OPERATION_INIT {0}
typedef struct psa_mac_operation_s { void *impl; } psa_mac_operation_t;
#define PSA_MAC_OPERATION_INIT {0}

psa_status_t psa_import_key(const psa_key_attributes_t *attr, const uint8_t *data, size_t len, psa_key_id_t *key);
psa_status_t psa_destroy_key(psa_key_id_t key);

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *in, size_t in_len, uint8_t *hash,
                              size_t hash_size, size_t *hash_len);
psa_status_t psa_hash_setup(psa_hash_operation_t *op, psa_algorithm_t alg);
psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *in, size_t in_len);
psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *hash, size_t hash_size, size_t *hash_len);
psa_status_t psa_hash_abort(psa_hash_operation_t *op);

psa_status_t psa_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t out_size, size_t *out_len);
psa_status_t psa_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t out_size, size_t *out_len);

psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
                             uint8_t *mac, size_t mac_size, size_t *mac_len);
psa_status_t psa_mac_sign_setup(psa_mac_operation_t *op, psa_key_id_t key, psa_algorithm_t alg);
psa_status_t psa_mac_update(psa_mac_operation_t *op, const uint8_t *in, size_t in_len);
psa_status_t psa_mac_sign_finish(psa_mac_operation_t *op, uint8_t *mac, size_t mac_size, size_t *mac_len);
psa_status_t psa_mac_abort(psa_mac_operation_t *op);

/* Oracle bookkeeping: number of keys currently imported (leak check). */
int mcx_psa_live_keys(void);

#ifdef __cplusplus
}
#endif
#endif
