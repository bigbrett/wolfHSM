/*
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfHSM.
 *
 * wolfHSM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfHSM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
 */
/*
 * test-refactor/misc/wh_test_portkey_algos.c
 *
 * End-to-end test of port keys in HMAC, KDF, RSA, ECC, Ed25519, Curve25519,
 * ML-DSA and ML-KEM requests. AES, CMAC and key wrap are covered in
 * misc/wh_test_portkey.c and misc/wh_test_portkey_crypto.c.
 *
 * One client talks to one server over the autopoll mem transport
 * (wh_test_transport_mem_autopoll.h), so the blocking client APIs work without
 * threads.
 *
 * The server's crypto callback is a mock port that holds one key of each
 * kind. Each test registers the keys it uses as fixed keys, by reference or
 * by value. For a key named by reference the mock runs the operation in
 * software with its own copy of the key. For a by-value key it exports the
 * key's bytes, in the encoding the keystore holds a key of that kind in.
 *
 *   _whTest_PortKeyHmac       - HMAC, and a software key right after a port
 *                               key
 *   _whTest_PortKeyKdf        - HKDF and CMAC KDF inputs, by value only
 *   _whTest_PortKeyRsa        - RSA private and public operations, the key
 *                               size, and the wolfCrypt API
 *   _whTest_PortKeyEcc        - ECDSA sign and verify, ECDH with either key,
 *                               make public and check key
 *   _whTest_PortKeyEd25519    - Ed25519 sign and verify
 *   _whTest_PortKeyCurve25519 - X25519, by value only
 *   _whTest_PortKeyMlDsa      - ML-DSA sign and verify
 *   _whTest_PortKeyMlKem      - ML-KEM encapsulate and decapsulate
 *   _whTest_PortKeyPolicy     - another client's key, and software affinity
 *   _whTest_PortKeyWrongKind  - a port key named in an operation it cannot run
 *   _whTest_PortKeyLoadEcc    - a client loads an ECC key and signs with it
 *                               (WOLFHSM_CFG_PORTKEY_LOAD)
 *   _whTest_PortKeyRefused    - LMS takes no port key
 *
 * Each algorithm's test also checks the usage flag its requests need, and that
 * a request fails if the port leaves a key reference to software.
 */

#include "wolfhsm/wh_settings.h"

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) &&                                    \
    defined(WOLFHSM_CFG_ENABLE_SERVER) && !defined(WOLFHSM_CFG_NO_CRYPTO) && \
    defined(WOLFHSM_CFG_PORTKEY)

#include <stdint.h>
#include <string.h>

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/error-crypt.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "wolfssl/wolfcrypt/cmac.h"
#include "wolfssl/wolfcrypt/hmac.h"
#include "wolfssl/wolfcrypt/kdf.h"
#include "wolfssl/wolfcrypt/rsa.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/ed25519.h"
#include "wolfssl/wolfcrypt/curve25519.h"
#include "wolfssl/wolfcrypt/wc_mldsa.h"
#include "wolfssl/wolfcrypt/wc_mlkem.h"
#if defined(WOLFSSL_HAVE_LMS)
#include "wolfssl/wolfcrypt/wc_lms.h"
#endif
#include "wolfssl/wolfcrypt/cryptocb.h"
#include "wolfssl/wolfcrypt/random.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_keyid.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_crypto.h"
#include "wolfhsm/wh_portkey.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_flash_ramsim.h"
#include "wolfhsm/wh_transport_mem.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_server.h"

#include "wh_test_common.h"
#include "wh_test_list.h"
#include "wh_test_transport_mem_autopoll.h"

#if !defined(NO_HMAC) && !defined(NO_SHA256)
#define TEST_HMAC
#endif
#if defined(HAVE_HKDF) && !defined(NO_SHA256)
#define TEST_HKDF
#endif
#if defined(HAVE_CMAC_KDF) && !defined(NO_AES) && defined(WOLFSSL_CMAC) && \
    defined(WOLFSSL_AES_DIRECT)
#define TEST_CMAC_KDF
#endif
#if !defined(NO_RSA) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    defined(USE_CERT_BUFFERS_2048)
#define TEST_RSA
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_DHE) && defined(USE_CERT_BUFFERS_256)
#define TEST_ECC
#endif
/* Older wolfCrypt has no key reference in an Ed25519 key */
#if defined(HAVE_ED25519) && defined(ED25519_MAX_ID_LEN)
#define TEST_ED25519
#endif
#ifdef HAVE_CURVE25519
#define TEST_CURVE25519
#endif
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_DILITHIUM_NO_VERIFY) && \
    !defined(WOLFSSL_DILITHIUM_NO_SIGN) &&                                  \
    !defined(WOLFSSL_DILITHIUM_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_DSA_44)
#define TEST_MLDSA
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_NO_ML_KEM_512) && \
    !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) &&                            \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) &&                         \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#define TEST_MLKEM
#endif

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLFHSM_CFG_DMA)
#define TEST_LMS
#endif

#if defined(TEST_RSA) || defined(TEST_ECC)
#include "wolfssl/certs_test.h"
#endif

#define BUFFER_SIZE 4096
#define FLASH_RAM_SIZE (1024 * 1024)
#define FLASH_SECTOR_SIZE (128 * 1024)
#define FLASH_PAGE_SIZE 8

#define MOCK_DEVID 0x4D4B414C
#define CLIENT_DEVID 0x484B4133

#define CLIENT_ID WH_TEST_DEFAULT_CLIENT_ID
#define OTHER_CLIENT_ID (WH_TEST_DEFAULT_CLIENT_ID + 1)

/* The mock port holds one key of each kind */
enum {
    MOCK_HMAC = 0, /* HMAC key bytes */
    MOCK_SECRET,   /* Secret bytes, a KDF input */
    MOCK_AES,      /* AES-128 key bytes, the CMAC KDF salt */
    MOCK_RSA,      /* RSA-2048 key pair DER */
    MOCK_ECC,      /* P-256 key pair DER */
    MOCK_ED25519,  /* Ed25519 key pair DER */
    MOCK_X25519,   /* Curve25519 key pair DER */
    MOCK_MLDSA,    /* ML-DSA-44 key pair DER */
    MOCK_MLKEM,    /* ML-KEM-512 encoded private key */
    MOCK_KIND_COUNT
};

/* Each kind of key has three port key IDs. A test can register it by
 * reference, by value, and with another owner or usage */
#define MOCK_ID_A(kind) ((kind) + 1)
#define MOCK_ID_B(kind) (0x20 + (kind) + 1)
#define MOCK_ID_C(kind) (0x40 + (kind) + 1)
#define MOCK_ID_KIND(id) ((int)(0x1F & (id)) - 1)
/* A loadable key that takes an ECC key */
#define MOCK_LOAD_ID 0x7F
#define MOCK_LOAD_MAX 256

/* Fits the largest key of the mock, the ML-DSA-44 key pair DER */
#define MOCK_KEY_MAX 4096

#define PORTKEY(id) ((whKeyId)WH_CLIENT_KEYID_MAKE_PORT(id))

#define BY_REF WH_PORTKEY_ACCESS_BY_REF
#define BY_VALUE WH_PORTKEY_ACCESS_BY_VALUE

#define USAGE_SIGN_VERIFY (WH_NVM_FLAGS_USAGE_SIGN | WH_NVM_FLAGS_USAGE_VERIFY)
#define USAGE_ALL WH_NVM_FLAGS_USAGE_ANY

#define TEST_MSG_SZ 80
#define TEST_HASH_SZ 32
#define TEST_KDF_OUT_SZ 40
#define TEST_RSA_SZ 256
#define TEST_ECC_SIG_SZ ECC_MAX_SIG_SIZE
#define TEST_ECC_PUB_SZ (1 + 2 * 32)

typedef struct {
    uint8_t  key[MOCK_KIND_COUNT][MOCK_KEY_MAX];
    uint16_t keyLen[MOCK_KIND_COUNT];
    int      ops;     /* Operations run with a key named by reference */
    int      exports; /* Keys exported by value */
    int      decline; /* Leave every key reference to software */
#ifdef WOLFHSM_CFG_PORTKEY_LOAD
    uint8_t  loaded[MOCK_LOAD_MAX];
    uint16_t loadedLen;
#endif
} MockPort;

static MockPort _mock;

static WC_RNG _rng[1];

static uint8_t _msg[TEST_MSG_SZ];
static uint8_t _hash[TEST_HASH_SZ];

static void _Pattern(uint8_t* buf, uint32_t sz, uint8_t seed)
{
    uint32_t i;

    for (i = 0; i < sz; i++) {
        buf[i] = (uint8_t)(seed ^ (i * 0x1D));
    }
}

/* Bytes of the key a key reference names, or NULL if it is not a key of this
 * kind */
static const uint8_t* _MockRefKey(const byte* ref, word32 refSz, int kind,
                                  uint16_t* outLen)
{
    whKeyId id = WH_KEYID_ERASED;

    if (wh_PortKey_KeyRefToId(ref, refSz, &id) != WH_ERROR_OK) {
        return NULL;
    }
#ifdef WOLFHSM_CFG_PORTKEY_LOAD
    if (id == MOCK_LOAD_ID) {
        if ((kind != MOCK_ECC) || (_mock.loadedLen == 0)) {
            return NULL;
        }
        *outLen = _mock.loadedLen;
        return _mock.loaded;
    }
#endif
    if ((MOCK_ID_KIND(id) != kind) || (_mock.keyLen[kind] == 0)) {
        return NULL;
    }
    *outLen = _mock.keyLen[kind];
    return _mock.key[kind];
}

/* An object with no key reference holds a software key, which the mock leaves
 * to wolfCrypt. A reference to a key the mock does not have is an error,
 * because software has no copy of it */
static int _MockKey(const unsigned char* id, int idLen, int kind,
                    const uint8_t** outKey, uint16_t* outLen)
{
    if (idLen <= 0) {
        return CRYPTOCB_UNAVAILABLE;
    }
    if (_mock.decline != 0) {
        /* What a port must never do with a key reference */
        return CRYPTOCB_UNAVAILABLE;
    }
    *outKey = _MockRefKey(id, (word32)idLen, kind, outLen);
    if (*outKey == NULL) {
        return WC_HW_E;
    }
    return 0;
}

static int _MockKeystore(wc_CryptoInfo* info)
{
    whKeyId id = WH_KEYID_ERASED;
    int     kind;

    switch (info->keystore.type) {
        case WC_KEYSTORE_EXPORT_PLAIN: {
            byte*   out   = info->keystore.op.exportPlain.key;
            word32* outSz = info->keystore.op.exportPlain.keySz;

            if (wh_PortKey_KeyRefToId(info->keystore.op.exportPlain.keyRef,
                                      info->keystore.op.exportPlain.keyRefSz,
                                      &id) != WH_ERROR_OK) {
                return BAD_FUNC_ARG;
            }
            kind = MOCK_ID_KIND(id);
            if ((kind < 0) || (kind >= MOCK_KIND_COUNT) ||
                (_mock.keyLen[kind] == 0)) {
                return BAD_FUNC_ARG;
            }
            if (out == NULL) {
                *outSz = _mock.keyLen[kind];
                return 0;
            }
            if (*outSz < _mock.keyLen[kind]) {
                return BUFFER_E;
            }
            memcpy(out, _mock.key[kind], _mock.keyLen[kind]);
            *outSz = _mock.keyLen[kind];
            _mock.exports++;
            return 0;
        }

#ifdef WOLFHSM_CFG_PORTKEY_LOAD
        case WC_KEYSTORE_IMPORT_PLAIN:
            if ((wh_PortKey_KeyRefToId(info->keystore.op.importPlain.keyRef,
                                       info->keystore.op.importPlain.keyRefSz,
                                       &id) != WH_ERROR_OK) ||
                (id != MOCK_LOAD_ID) ||
                (info->keystore.op.importPlain.keySz > MOCK_LOAD_MAX)) {
                return BAD_FUNC_ARG;
            }
            memcpy(_mock.loaded, info->keystore.op.importPlain.key,
                   info->keystore.op.importPlain.keySz);
            _mock.loadedLen = (uint16_t)info->keystore.op.importPlain.keySz;
            return 0;

        case WC_KEYSTORE_DELETE:
            if ((wh_PortKey_KeyRefToId(info->keystore.op.deleteKey.keyRef,
                                       info->keystore.op.deleteKey.keyRefSz,
                                       &id) != WH_ERROR_OK) ||
                (id != MOCK_LOAD_ID)) {
                return BAD_FUNC_ARG;
            }
            wh_Utils_ForceZero(_mock.loaded, sizeof(_mock.loaded));
            _mock.loadedLen = 0;
            return 0;
#endif /* WOLFHSM_CFG_PORTKEY_LOAD */

        default:
            return CRYPTOCB_UNAVAILABLE;
    }
}

#ifdef TEST_HMAC
static int _MockHmac(wc_CryptoInfo* info)
{
    Hmac*          hmac   = info->hmac.hmac;
    const uint8_t* key    = NULL;
    uint16_t       keyLen = 0;
    uint8_t        mac[WC_MAX_DIGEST_SIZE];
    word32         macSz = sizeof(mac);
    int            ret;

    /* Key bytes passed in are a software key, and wolfCrypt has not set up
     * hmac yet. The server clears hmac before sending them, so fail on a key
     * reference to catch a stale one */
    if (info->hmac.key != NULL) {
        return (hmac->idLen != 0) ? BAD_STATE_E : CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockKey(hmac->id, hmac->idLen, MOCK_HMAC, &key, &keyLen);
    if (ret != 0) {
        return ret;
    }
    /* The mock computes whole MACs only */
    if (!WC_CRYPTOCB_HMAC_IS_ONESHOT(info)) {
        return WC_HW_E;
    }
    ret = wc_HmacGenerate(info->hmac.macType, mac, &macSz, info->hmac.in,
                          info->hmac.inSz, key, keyLen);
    if (ret == 0) {
        memcpy(info->hmac.digest, mac, macSz);
        _mock.ops++;
    }
    wh_Utils_ForceZero(mac, sizeof(mac));
    return ret;
}
#endif /* TEST_HMAC */

#ifdef TEST_RSA
static int _MockRsaLoad(const RsaKey* ref, RsaKey* sw)
{
    const uint8_t* der    = NULL;
    uint16_t       derLen = 0;
    int            ret;

    ret = _MockKey(ref->id, ref->idLen, MOCK_RSA, &der, &derLen);
    if (ret == 0) {
        ret = wc_InitRsaKey_ex(sw, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wh_Crypto_RsaDeserializeKeyDer(derLen, der, sw);
        if (ret != 0) {
            wc_FreeRsaKey(sw);
        }
    }
    return ret;
}

static int _MockRsa(wc_CryptoInfo* info)
{
    RsaKey sw[1];
    int    ret;

    ret = _MockRsaLoad(info->pk.rsa.key, sw);
    if (ret == 0) {
        ret = wc_RsaFunction(info->pk.rsa.in, info->pk.rsa.inLen,
                             info->pk.rsa.out, info->pk.rsa.outLen,
                             info->pk.rsa.type, sw, _rng);
        wc_FreeRsaKey(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

static int _MockRsaGetSize(wc_CryptoInfo* info)
{
    RsaKey sw[1];
    int    ret;

    ret = _MockRsaLoad(info->pk.rsa_get_size.key, sw);
    if (ret == 0) {
        *info->pk.rsa_get_size.keySize = wc_RsaEncryptSize(sw);
        wc_FreeRsaKey(sw);
    }
    return ret;
}
#endif /* TEST_RSA */

#ifdef TEST_ECC
static int _MockEccLoad(const ecc_key* ref, ecc_key* sw)
{
    const uint8_t* der    = NULL;
    uint16_t       derLen = 0;
    int            ret;

    ret = _MockKey(ref->id, ref->idLen, MOCK_ECC, &der, &derLen);
    if (ret == 0) {
        ret = wc_ecc_init_ex(sw, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wh_Crypto_EccDeserializeKeyDer(der, derLen, sw);
        if (ret != 0) {
            wc_ecc_free(sw);
        }
    }
    return ret;
}

static int _MockEccSign(wc_CryptoInfo* info)
{
    ecc_key sw[1];
    int     ret;

    ret = _MockEccLoad(info->pk.eccsign.key, sw);
    if (ret == 0) {
        ret = wc_ecc_sign_hash(info->pk.eccsign.in, info->pk.eccsign.inlen,
                               info->pk.eccsign.out, info->pk.eccsign.outlen,
                               info->pk.eccsign.rng, sw);
        wc_ecc_free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

static int _MockEccVerify(wc_CryptoInfo* info)
{
    ecc_key sw[1];
    int     ret;

    ret = _MockEccLoad(info->pk.eccverify.key, sw);
    if (ret == 0) {
        ret = wc_ecc_verify_hash(
            info->pk.eccverify.sig, info->pk.eccverify.siglen,
            info->pk.eccverify.hash, info->pk.eccverify.hashlen,
            info->pk.eccverify.res, sw);
        wc_ecc_free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

/* The private key is named by reference and the public key holds a point */
static int _MockEcdh(wc_CryptoInfo* info)
{
    ecc_key sw[1];
    int     ret;

    ret = _MockEccLoad(info->pk.ecdh.private_key, sw);
    if (ret == 0) {
#ifdef ECC_TIMING_RESISTANT
        /* The server leaves its RNG on the key it passes by reference */
        ret = wc_ecc_set_rng(sw, info->pk.ecdh.private_key->rng);
        if ((ret == 0) && (info->pk.ecdh.private_key->rng == NULL)) {
            ret = MISSING_RNG_E;
        }
#endif
        if (ret == 0) {
            ret = wc_ecc_shared_secret(sw, info->pk.ecdh.public_key,
                                       info->pk.ecdh.out, info->pk.ecdh.outlen);
        }
        wc_ecc_free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}
#endif /* TEST_ECC */

#ifdef TEST_ED25519
static int _MockEd25519Load(const ed25519_key* ref, ed25519_key* sw)
{
    const uint8_t* der    = NULL;
    uint16_t       derLen = 0;
    int            ret;

    ret = _MockKey(ref->id, ref->idLen, MOCK_ED25519, &der, &derLen);
    if (ret == 0) {
        ret = wc_ed25519_init_ex(sw, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wh_Crypto_Ed25519DeserializeKeyDer(der, derLen, sw);
        if (ret != 0) {
            wc_ed25519_free(sw);
        }
    }
    return ret;
}

static int _MockEd25519Sign(wc_CryptoInfo* info)
{
    ed25519_key sw[1];
    int         ret;

    ret = _MockEd25519Load(info->pk.ed25519sign.key, sw);
    if (ret == 0) {
        ret = wc_ed25519_sign_msg_ex(
            info->pk.ed25519sign.in, info->pk.ed25519sign.inLen,
            info->pk.ed25519sign.out, info->pk.ed25519sign.outLen, sw,
            info->pk.ed25519sign.type, info->pk.ed25519sign.context,
            info->pk.ed25519sign.contextLen);
        wc_ed25519_free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

static int _MockEd25519Verify(wc_CryptoInfo* info)
{
    ed25519_key sw[1];
    int         ret;

    ret = _MockEd25519Load(info->pk.ed25519verify.key, sw);
    if (ret == 0) {
        ret = wc_ed25519_verify_msg_ex(
            info->pk.ed25519verify.sig, info->pk.ed25519verify.sigLen,
            info->pk.ed25519verify.msg, info->pk.ed25519verify.msgLen,
            info->pk.ed25519verify.res, sw, info->pk.ed25519verify.type,
            info->pk.ed25519verify.context, info->pk.ed25519verify.contextLen);
        wc_ed25519_free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}
#endif /* TEST_ED25519 */

#ifdef TEST_MLDSA
static int _MockMlDsaLoad(const wc_MlDsaKey* ref, wc_MlDsaKey* sw)
{
    const uint8_t* der    = NULL;
    uint16_t       derLen = 0;
    int            ret;

    ret = _MockKey(ref->id, ref->idLen, MOCK_MLDSA, &der, &derLen);
    if (ret == 0) {
        ret = wc_MlDsaKey_Init(sw, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wh_Crypto_MlDsaDeserializeKeyDer(der, derLen, sw);
        if (ret != 0) {
            wc_MlDsaKey_Free(sw);
        }
    }
    return ret;
}

static int _MockMlDsaSign(wc_CryptoInfo* info)
{
    wc_MlDsaKey sw[1];
    int         ret;

    if (info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_MLDSA) {
        return CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockMlDsaLoad((const wc_MlDsaKey*)info->pk.pqc_sign.key, sw);
    if (ret == 0) {
        if (info->pk.pqc_sign.preHashType != WC_HASH_TYPE_NONE) {
            ret = wc_MlDsaKey_SignCtxHash(
                sw, info->pk.pqc_sign.context, info->pk.pqc_sign.contextLen,
                info->pk.pqc_sign.out, info->pk.pqc_sign.outlen,
                info->pk.pqc_sign.in, info->pk.pqc_sign.inlen,
                (int)info->pk.pqc_sign.preHashType, info->pk.pqc_sign.rng);
        }
        else {
            ret = wc_MlDsaKey_SignCtx(
                sw, info->pk.pqc_sign.context, info->pk.pqc_sign.contextLen,
                info->pk.pqc_sign.out, info->pk.pqc_sign.outlen,
                info->pk.pqc_sign.in, info->pk.pqc_sign.inlen,
                info->pk.pqc_sign.rng);
        }
        wc_MlDsaKey_Free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

static int _MockMlDsaVerify(wc_CryptoInfo* info)
{
    wc_MlDsaKey sw[1];
    int         ret;

    if (info->pk.pqc_verify.type != WC_PQC_SIG_TYPE_MLDSA) {
        return CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockMlDsaLoad((const wc_MlDsaKey*)info->pk.pqc_verify.key, sw);
    if (ret == 0) {
        if (info->pk.pqc_verify.preHashType != WC_HASH_TYPE_NONE) {
            ret = wc_MlDsaKey_VerifyCtxHash(
                sw, info->pk.pqc_verify.sig, info->pk.pqc_verify.siglen,
                info->pk.pqc_verify.context, info->pk.pqc_verify.contextLen,
                info->pk.pqc_verify.msg, info->pk.pqc_verify.msglen,
                (int)info->pk.pqc_verify.preHashType, info->pk.pqc_verify.res);
        }
        else {
            ret = wc_MlDsaKey_VerifyCtx(
                sw, info->pk.pqc_verify.sig, info->pk.pqc_verify.siglen,
                info->pk.pqc_verify.context, info->pk.pqc_verify.contextLen,
                info->pk.pqc_verify.msg, info->pk.pqc_verify.msglen,
                info->pk.pqc_verify.res);
        }
        wc_MlDsaKey_Free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}
#endif /* TEST_MLDSA */

#ifdef TEST_MLKEM
static int _MockMlKemLoad(const MlKemKey* ref, MlKemKey* sw)
{
    const uint8_t* bytes = NULL;
    uint16_t       len   = 0;
    int            ret;

    ret = _MockKey(ref->id, ref->idLen, MOCK_MLKEM, &bytes, &len);
    if (ret == 0) {
        /* The server sets the level the client asked for */
        ret = (ref->type == WC_ML_KEM_512) ? 0 : WC_HW_E;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Init(sw, WC_ML_KEM_512, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wh_Crypto_MlKemDeserializeKey(bytes, len, sw);
        if (ret != 0) {
            wc_MlKemKey_Free(sw);
        }
    }
    return ret;
}

static int _MockMlKemEncaps(wc_CryptoInfo* info)
{
    MlKemKey sw[1];
    int      ret;

    if (info->pk.pqc_encaps.type != WC_PQC_KEM_TYPE_MLKEM) {
        return CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockMlKemLoad((const MlKemKey*)info->pk.pqc_encaps.key, sw);
    if (ret == 0) {
        ret = wc_MlKemKey_Encapsulate(sw, info->pk.pqc_encaps.ciphertext,
                                      info->pk.pqc_encaps.sharedSecret,
                                      info->pk.pqc_encaps.rng);
        wc_MlKemKey_Free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}

static int _MockMlKemDecaps(wc_CryptoInfo* info)
{
    MlKemKey sw[1];
    int      ret;

    if (info->pk.pqc_decaps.type != WC_PQC_KEM_TYPE_MLKEM) {
        return CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockMlKemLoad((const MlKemKey*)info->pk.pqc_decaps.key, sw);
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(sw, info->pk.pqc_decaps.sharedSecret,
                                      info->pk.pqc_decaps.ciphertext,
                                      info->pk.pqc_decaps.ciphertextLen);
        wc_MlKemKey_Free(sw);
        if (ret == 0) {
            _mock.ops++;
        }
    }
    return ret;
}
#endif /* TEST_MLKEM */

static int _MockPk(wc_CryptoInfo* info)
{
    switch (info->pk.type) {
#ifdef TEST_RSA
        case WC_PK_TYPE_RSA:
            return _MockRsa(info);
        case WC_PK_TYPE_RSA_GET_SIZE:
            return _MockRsaGetSize(info);
#endif
#ifdef TEST_ECC
        case WC_PK_TYPE_ECDSA_SIGN:
            return _MockEccSign(info);
        case WC_PK_TYPE_ECDSA_VERIFY:
            return _MockEccVerify(info);
        case WC_PK_TYPE_ECDH:
            return _MockEcdh(info);
#endif
#ifdef TEST_ED25519
        case WC_PK_TYPE_ED25519_SIGN:
            return _MockEd25519Sign(info);
        case WC_PK_TYPE_ED25519_VERIFY:
            return _MockEd25519Verify(info);
#endif
#ifdef TEST_MLDSA
        case WC_PK_TYPE_PQC_SIG_SIGN:
            return _MockMlDsaSign(info);
        case WC_PK_TYPE_PQC_SIG_VERIFY:
            return _MockMlDsaVerify(info);
#endif
#ifdef TEST_MLKEM
        case WC_PK_TYPE_PQC_KEM_ENCAPS:
            return _MockMlKemEncaps(info);
        case WC_PK_TYPE_PQC_KEM_DECAPS:
            return _MockMlKemDecaps(info);
#endif
        default:
            return CRYPTOCB_UNAVAILABLE;
    }
}

static int _MockCryptoCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;

    switch (info->algo_type) {
        case WC_ALGO_TYPE_KEYSTORE:
            return _MockKeystore(info);
#ifdef TEST_HMAC
        case WC_ALGO_TYPE_HMAC:
            return _MockHmac(info);
#endif
        case WC_ALGO_TYPE_PK:
            return _MockPk(info);
        default:
            return CRYPTOCB_UNAVAILABLE;
    }
}

static int _MockMakeKeys(void)
{
    uint16_t len;

    memset(&_mock, 0, sizeof(_mock));

    _Pattern(_mock.key[MOCK_HMAC], 32, 0x4A);
    _mock.keyLen[MOCK_HMAC] = 32;
    _Pattern(_mock.key[MOCK_SECRET], 32, 0x9D);
    _mock.keyLen[MOCK_SECRET] = 32;
    _Pattern(_mock.key[MOCK_AES], AES_128_KEY_SIZE, 0x61);
    _mock.keyLen[MOCK_AES] = AES_128_KEY_SIZE;

#ifdef TEST_RSA
    WH_TEST_ASSERT_RETURN(sizeof_client_key_der_2048 <= MOCK_KEY_MAX);
    memcpy(_mock.key[MOCK_RSA], client_key_der_2048,
           sizeof_client_key_der_2048);
    _mock.keyLen[MOCK_RSA] = (uint16_t)sizeof_client_key_der_2048;
#endif

#ifdef TEST_ECC
    WH_TEST_ASSERT_RETURN(sizeof_ecc_clikey_der_256 <= MOCK_KEY_MAX);
    memcpy(_mock.key[MOCK_ECC], ecc_clikey_der_256, sizeof_ecc_clikey_der_256);
    _mock.keyLen[MOCK_ECC] = (uint16_t)sizeof_ecc_clikey_der_256;
#endif

#ifdef TEST_ED25519
    {
        ed25519_key key[1];

        len = 0;
        WH_TEST_RETURN_ON_FAIL(wc_ed25519_init_ex(key, NULL, INVALID_DEVID));
        WH_TEST_RETURN_ON_FAIL(
            wc_ed25519_make_key(_rng, ED25519_KEY_SIZE, key));
        WH_TEST_RETURN_ON_FAIL(wh_Crypto_Ed25519SerializeKeyDer(
            key, MOCK_KEY_MAX, _mock.key[MOCK_ED25519], &len));
        wc_ed25519_free(key);
        _mock.keyLen[MOCK_ED25519] = len;
    }
#endif

#ifdef TEST_CURVE25519
    {
        curve25519_key key[1];

        len = MOCK_KEY_MAX;
        WH_TEST_RETURN_ON_FAIL(wc_curve25519_init_ex(key, NULL, INVALID_DEVID));
        WH_TEST_RETURN_ON_FAIL(
            wc_curve25519_make_key(_rng, CURVE25519_KEYSIZE, key));
        WH_TEST_RETURN_ON_FAIL(wh_Crypto_Curve25519SerializeKey(
            key, _mock.key[MOCK_X25519], &len));
        wc_curve25519_free(key);
        _mock.keyLen[MOCK_X25519] = len;
    }
#endif

#ifdef TEST_MLDSA
    {
        static wc_MlDsaKey key[1];

        len = 0;
        WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_Init(key, NULL, INVALID_DEVID));
        WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_SetParams(key, WC_ML_DSA_44));
        WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_MakeKey(key, _rng));
        WH_TEST_RETURN_ON_FAIL(wh_Crypto_MlDsaSerializeKeyDer(
            key, MOCK_KEY_MAX, _mock.key[MOCK_MLDSA], &len));
        wc_MlDsaKey_Free(key);
        _mock.keyLen[MOCK_MLDSA] = len;
    }
#endif

#ifdef TEST_MLKEM
    {
        MlKemKey key[1];

        len = 0;
        WH_TEST_RETURN_ON_FAIL(
            wc_MlKemKey_Init(key, WC_ML_KEM_512, NULL, INVALID_DEVID));
        WH_TEST_RETURN_ON_FAIL(wc_MlKemKey_MakeKey(key, _rng));
        WH_TEST_RETURN_ON_FAIL(wh_Crypto_MlKemSerializeKey(
            key, MOCK_KEY_MAX, _mock.key[MOCK_MLKEM], &len));
        wc_MlKemKey_Free(key);
        _mock.keyLen[MOCK_MLKEM] = len;
    }
#endif

    (void)len;
    return WH_ERROR_OK;
}

typedef struct {
    whServerContext                     server[1];
    whClientContext                     client[1];
    whServerCryptoContext               crypto[1];
    uint8_t                             reqBuf[BUFFER_SIZE];
    uint8_t                             respBuf[BUFFER_SIZE];
    whTransportMemConfig                tmcf[1];
    whTransportServerCb                 tscb[1];
    whTransportMemServerContext         tmsc[1];
    whCommServerConfig                  cs_conf[1];
    whTransportClientCb                 tccb[1];
    whTransportMemAutopollClientContext tmcc[1];
    whCommClientConfig                  cc_conf[1];
    whClientConfig                      c_conf[1];
    whServerConfig                      s_conf[1];
    whNvmContext                        nvm[1];
    whPortKeyContext                    portKey[1];
    whPortKeyConfig                     pks_conf[1];
    whFlashRamsimCtx                    fc[1];
    whFlashRamsimCfg                    fc_conf[1];
    whFlashCb                           fcb[1];
    whNvmFlashConfig                    nf_conf[1];
    whNvmFlashContext                   nfc[1];
    whNvmCb                             nfcb[1];
    whNvmConfig                         n_conf[1];
} TestCtx;

static TestCtx _testCtx;
static uint8_t _flashMemory[FLASH_RAM_SIZE];

static int _Setup(TestCtx* t)
{
    uint32_t outClientId = 0;
    uint32_t outServerId = 0;

    memset(t, 0, sizeof(*t));
    memset(_flashMemory, 0, sizeof(_flashMemory));

    _Pattern(_msg, sizeof(_msg), 0x11);
    _Pattern(_hash, sizeof(_hash), 0x5C);

    t->fc_conf[0] = (whFlashRamsimCfg){
        .size       = FLASH_RAM_SIZE,
        .sectorSize = FLASH_SECTOR_SIZE,
        .pageSize   = FLASH_PAGE_SIZE,
        .erasedByte = ~(uint8_t)0,
        .memory     = _flashMemory,
    };
    t->fcb[0]     = (whFlashCb)WH_FLASH_RAMSIM_CB;
    t->nf_conf[0] = (whNvmFlashConfig){
        .cb      = t->fcb,
        .context = t->fc,
        .config  = t->fc_conf,
    };
    t->nfcb[0]   = (whNvmCb)WH_NVM_FLASH_CB;
    t->n_conf[0] = (whNvmConfig){
        .cb      = t->nfcb,
        .context = t->nfc,
        .config  = t->nf_conf,
    };
    t->tmcf[0] = (whTransportMemConfig){
        .req       = (whTransportMemCsr*)t->reqBuf,
        .req_size  = sizeof(t->reqBuf),
        .resp      = (whTransportMemCsr*)t->respBuf,
        .resp_size = sizeof(t->respBuf),
    };
    t->tscb[0]    = (whTransportServerCb)WH_TRANSPORT_MEM_SERVER_CB;
    t->cs_conf[0] = (whCommServerConfig){
        .transport_cb      = t->tscb,
        .transport_context = (void*)t->tmsc,
        .transport_config  = (void*)t->tmcf,
        .server_id         = 211,
    };
    t->tccb[0]      = (whTransportClientCb)WH_TRANSPORT_MEM_AUTOPOLL_CLIENT_CB;
    t->tmcc->server = t->server;
    t->cc_conf[0]   = (whCommClientConfig){
          .transport_cb      = t->tccb,
          .transport_context = (void*)t->tmcc,
          .transport_config  = (void*)t->tmcf,
          .client_id         = CLIENT_ID,
    };
    t->c_conf[0] = (whClientConfig){
        .comm  = t->cc_conf,
        .devId = CLIENT_DEVID,
    };
    t->s_conf[0] = (whServerConfig){
        .comm_config = t->cs_conf,
        .nvm         = t->nvm,
        .crypto      = t->crypto,
        .devId       = MOCK_DEVID,
        .portKey     = t->portKey,
    };

    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(_rng, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(_MockMakeKeys());
    WH_TEST_RETURN_ON_FAIL(
        wc_CryptoCb_RegisterDevice(MOCK_DEVID, _MockCryptoCb, NULL));
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_Init(t->nvm, t->n_conf));
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_Init(t->portKey, t->pks_conf));
    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(t->crypto->rng, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(t->server, t->s_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_SetConnected(t->server, WH_COMM_CONNECTED));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(t->client, t->c_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CommInit(t->client, &outClientId, &outServerId));
    WH_TEST_ASSERT_RETURN(outClientId == CLIENT_ID);
    return WH_ERROR_OK;
}

static void _Cleanup(TestCtx* t)
{
    (void)wh_Client_Cleanup(t->client);
    (void)wh_Server_Cleanup(t->server);
    (void)wc_FreeRng(t->crypto->rng);
    (void)wh_PortKey_Cleanup(t->portKey);
    (void)wh_Nvm_Cleanup(t->nvm);
    wc_CryptoCb_UnRegisterDevice(MOCK_DEVID);
    (void)wc_FreeRng(_rng);
    (void)wolfCrypt_Cleanup();
    wh_Utils_ForceZero(&_mock, sizeof(_mock));
}

/* Simulate an HSM reset, which empties the port key records */
static int _Reboot(TestCtx* t)
{
    (void)wh_PortKey_Cleanup(t->portKey);
    return wh_PortKey_Init(t->portKey, t->pks_conf);
}

/* owner is the client that may use the key, or 0 for every client */
static int _Register(TestCtx* t, int id, uint16_t owner, whNvmFlags flags,
                     uint32_t accessMode)
{
    return wh_PortKey_RegisterFixed(
        t->portKey, WH_MAKE_KEYID(WH_KEYTYPE_PORT, owner, id), flags,
        _mock.keyLen[MOCK_ID_KIND(id)], accessMode);
}

/* Reset the records and register one kind of key three times. A is by
 * reference and B by value with flags, and C is by reference with flagsC */
static int _RegisterKind(TestCtx* t, int kind, whNvmFlags flags,
                         whNvmFlags flagsC)
{
    WH_TEST_RETURN_ON_FAIL(_Reboot(t));
    WH_TEST_RETURN_ON_FAIL(
        _Register(t, MOCK_ID_A(kind), WH_KEYUSER_GLOBAL, flags, BY_REF));
    WH_TEST_RETURN_ON_FAIL(
        _Register(t, MOCK_ID_B(kind), WH_KEYUSER_GLOBAL, flags, BY_VALUE));
    return _Register(t, MOCK_ID_C(kind), WH_KEYUSER_GLOBAL, flagsC, BY_REF);
}

/* Counters before a request, to check where it ran */
typedef struct {
    int ops;
    int exports;
} MockMark;

static void _Mark(MockMark* m)
{
    m->ops     = _mock.ops;
    m->exports = _mock.exports;
}

/* A request with a key named by reference ran in the mock. One with a by-value
 * key exported the key and ran in software */
#define CHECK_RAN(mark, byValue)                                    \
    do {                                                            \
        if (byValue) {                                              \
            WH_TEST_ASSERT_RETURN(_mock.ops == (mark).ops);         \
            WH_TEST_ASSERT_RETURN(_mock.exports > (mark).exports);  \
        }                                                           \
        else {                                                      \
            WH_TEST_ASSERT_RETURN(_mock.ops > (mark).ops);          \
            WH_TEST_ASSERT_RETURN(_mock.exports == (mark).exports); \
        }                                                           \
    } while (0)

/* A refused request reached neither */
#define CHECK_NOT_RAN(mark)                                     \
    do {                                                        \
        WH_TEST_ASSERT_RETURN(_mock.ops == (mark).ops);         \
        WH_TEST_ASSERT_RETURN(_mock.exports == (mark).exports); \
    } while (0)

#ifdef TEST_HMAC
static int _Hmac(whClientContext* c, whKeyId keyId, const uint8_t* key,
                 uint32_t keyLen, int dma, uint8_t* mac, uint32_t* macLen)
{
#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_HmacGenerateDma(c, WC_SHA256, keyId, key, keyLen, _msg,
                                         sizeof(_msg), mac, macLen);
    }
#endif
    (void)dma;
    return wh_Client_HmacGenerate(c, WC_SHA256, keyId, key, keyLen, _msg,
                                  sizeof(_msg), mac, macLen);
}

static int _whTest_PortKeyHmac(TestCtx* t)
{
    whClientContext* c = t->client;
    uint8_t          exp[WC_SHA256_DIGEST_SIZE];
    word32           expSz = sizeof(exp);
    uint8_t          mac[WC_MAX_DIGEST_SIZE];
    uint32_t         macLen;
    uint8_t          swKey[32];
    uint8_t          swExp[WC_SHA256_DIGEST_SIZE];
    word32           swExpSz                 = sizeof(swExp);
    uint8_t          label[WH_NVM_LABEL_LEN] = "hmac key";
    uint16_t         cached                  = WH_KEYID_ERASED;
    MockMark         mark;
    int              dma;
    int              byValue;

    /* HMAC returns the MAC, so the key needs sign usage */
    WH_TEST_RETURN_ON_FAIL(_RegisterKind(t, MOCK_HMAC, USAGE_SIGN_VERIFY,
                                         WH_NVM_FLAGS_USAGE_VERIFY));
    WH_TEST_RETURN_ON_FAIL(wc_HmacGenerate(WC_SHA256, exp, &expSz, _msg,
                                           sizeof(_msg), _mock.key[MOCK_HMAC],
                                           _mock.keyLen[MOCK_HMAC]));
    _Pattern(swKey, sizeof(swKey), 0xB7);
    WH_TEST_RETURN_ON_FAIL(wc_HmacGenerate(WC_SHA256, swExp, &swExpSz, _msg,
                                           sizeof(_msg), swKey, sizeof(swKey)));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyCache(c, WH_NVM_FLAGS_USAGE_SIGN, label,
                                              sizeof(label), swKey,
                                              sizeof(swKey), &cached));

    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        for (byValue = 0; byValue < 2; byValue++) {
            whKeyId keyId =
                PORTKEY(byValue ? MOCK_ID_B(MOCK_HMAC) : MOCK_ID_A(MOCK_HMAC));

            _Mark(&mark);
            macLen = sizeof(mac);
            WH_TEST_RETURN_ON_FAIL(_Hmac(c, keyId, NULL, 0, dma, mac, &macLen));
            WH_TEST_ASSERT_RETURN(macLen == expSz);
            WH_TEST_ASSERT_RETURN(memcmp(mac, exp, expSz) == 0);
            CHECK_RAN(mark, byValue);

            /* A software key right after the port key must reach the port
             * with no key reference. The mock fails a request that has both
             * key bytes and a reference */
            macLen = sizeof(mac);
            WH_TEST_RETURN_ON_FAIL(_Hmac(c, WH_KEYID_ERASED, swKey,
                                         sizeof(swKey), dma, mac, &macLen));
            WH_TEST_ASSERT_RETURN(memcmp(mac, swExp, swExpSz) == 0);
            macLen = sizeof(mac);
            WH_TEST_RETURN_ON_FAIL(_Hmac(c, keyId, NULL, 0, dma, mac, &macLen));
            macLen = sizeof(mac);
            WH_TEST_RETURN_ON_FAIL(
                _Hmac(c, cached, NULL, 0, dma, mac, &macLen));
            WH_TEST_ASSERT_RETURN(memcmp(mac, swExp, swExpSz) == 0);
        }

        _Mark(&mark);
        macLen = sizeof(mac);
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _Hmac(c, PORTKEY(MOCK_ID_C(MOCK_HMAC)), NULL, 0,
                                    dma, mac, &macLen));
        /* The port did not register this ID */
        WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                              _Hmac(c, PORTKEY(MOCK_ID_A(MOCK_SECRET)), NULL, 0,
                                    dma, mac, &macLen));
        CHECK_NOT_RAN(mark);

        /* If the port leaves the key reference to software, the request fails
         * rather than use an empty key */
        _mock.decline = 1;
        macLen        = sizeof(mac);
        WH_TEST_ASSERT_RETURN(0 != _Hmac(c, PORTKEY(MOCK_ID_A(MOCK_HMAC)), NULL,
                                         0, dma, mac, &macLen));
        _mock.decline = 0;
    }

    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, cached));
    return WH_ERROR_OK;
}
#endif /* TEST_HMAC */

#if defined(TEST_HKDF) || defined(TEST_CMAC_KDF)
/* A KDF runs on the bytes of its inputs, so it takes a by-value key and
 * refuses a key accessed by reference */
static int _whTest_PortKeyKdf(TestCtx* t)
{
    whClientContext* c      = t->client;
    const uint8_t    salt[] = "port key kdf salt";
    const uint8_t    info[] = "port key kdf info";
    uint8_t          exp[TEST_KDF_OUT_SZ];
    uint8_t          out[TEST_KDF_OUT_SZ];
    whKeyId          secretRef   = PORTKEY(MOCK_ID_A(MOCK_SECRET));
    whKeyId          secretVal   = PORTKEY(MOCK_ID_B(MOCK_SECRET));
    whKeyId          secretNoUse = PORTKEY(MOCK_ID_C(MOCK_SECRET));
    MockMark         mark;

    /* C is by value, so only its usage can refuse it */
    WH_TEST_RETURN_ON_FAIL(_Reboot(t));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_A(MOCK_SECRET),
                                     WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_REF));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_B(MOCK_SECRET),
                                     WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_VALUE));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_C(MOCK_SECRET),
                                     WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_ENCRYPT, BY_VALUE));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_A(MOCK_AES), WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_REF));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_B(MOCK_AES), WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_VALUE));

#ifdef TEST_HKDF
    {
        uint8_t  label[WH_NVM_LABEL_LEN] = "hkdf out";
        uint16_t outSz                   = sizeof(out);
        whKeyId  derived                 = WH_KEYID_ERASED;

        WH_TEST_RETURN_ON_FAIL(wc_HKDF(
            WC_SHA256, _mock.key[MOCK_SECRET], _mock.keyLen[MOCK_SECRET], salt,
            sizeof(salt), info, sizeof(info), exp, sizeof(exp)));

        _Mark(&mark);
        memset(out, 0, sizeof(out));
        WH_TEST_RETURN_ON_FAIL(wh_Client_HkdfMakeExportKey(
            c, WC_SHA256, secretVal, NULL, 0, salt, sizeof(salt), info,
            sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, sizeof(exp)) == 0);
        CHECK_RAN(mark, 1);

        WH_TEST_RETURN_ON_FAIL(wh_Client_HkdfMakeCacheKey(
            c, WC_SHA256, secretVal, NULL, 0, salt, sizeof(salt), info,
            sizeof(info), &derived, WH_NVM_FLAGS_USAGE_ANY, label,
            sizeof(label), sizeof(out)));
        memset(out, 0, sizeof(out));
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_KeyExport(c, derived, label, sizeof(label), out, &outSz));
        WH_TEST_ASSERT_RETURN(outSz == sizeof(exp));
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, sizeof(exp)) == 0);
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, derived));

        _Mark(&mark);
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_NOTFOUND ==
            wh_Client_HkdfMakeExportKey(c, WC_SHA256, secretRef, NULL, 0, salt,
                                        sizeof(salt), info, sizeof(info), out,
                                        sizeof(out)));
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_USAGE ==
            wh_Client_HkdfMakeExportKey(c, WC_SHA256, secretNoUse, NULL, 0,
                                        salt, sizeof(salt), info, sizeof(info),
                                        out, sizeof(out)));
        CHECK_NOT_RAN(mark);
    }
#endif /* TEST_HKDF */

#ifdef TEST_CMAC_KDF
    {
        whKeyId saltRef = PORTKEY(MOCK_ID_A(MOCK_AES));
        whKeyId saltVal = PORTKEY(MOCK_ID_B(MOCK_AES));

        WH_TEST_RETURN_ON_FAIL(wc_KDA_KDF_twostep_cmac(
            _mock.key[MOCK_AES], _mock.keyLen[MOCK_AES], _mock.key[MOCK_SECRET],
            _mock.keyLen[MOCK_SECRET], info, sizeof(info), exp, sizeof(exp),
            NULL, INVALID_DEVID));

        _Mark(&mark);
        memset(out, 0, sizeof(out));
        WH_TEST_RETURN_ON_FAIL(wh_Client_CmacKdfMakeExportKey(
            c, saltVal, NULL, 0, secretVal, NULL, 0, info, sizeof(info), out,
            sizeof(out)));
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, sizeof(exp)) == 0);
        CHECK_RAN(mark, 1);

        memset(out, 0, sizeof(out));
        WH_TEST_RETURN_ON_FAIL(wh_Client_CmacKdfMakeExportKey(
            c, saltVal, NULL, 0, WH_KEYID_ERASED, _mock.key[MOCK_SECRET],
            _mock.keyLen[MOCK_SECRET], info, sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, sizeof(exp)) == 0);
        memset(out, 0, sizeof(out));
        WH_TEST_RETURN_ON_FAIL(wh_Client_CmacKdfMakeExportKey(
            c, WH_KEYID_ERASED, _mock.key[MOCK_AES], _mock.keyLen[MOCK_AES],
            secretVal, NULL, 0, info, sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, sizeof(exp)) == 0);

        _Mark(&mark);
        WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                              wh_Client_CmacKdfMakeExportKey(
                                  c, saltRef, NULL, 0, secretVal, NULL, 0, info,
                                  sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(_mock.exports == mark.exports);
        WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                              wh_Client_CmacKdfMakeExportKey(
                                  c, saltVal, NULL, 0, secretRef, NULL, 0, info,
                                  sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              wh_Client_CmacKdfMakeExportKey(
                                  c, saltVal, NULL, 0, secretNoUse, NULL, 0,
                                  info, sizeof(info), out, sizeof(out)));
        WH_TEST_ASSERT_RETURN(_mock.ops == mark.ops);
    }
#endif /* TEST_CMAC_KDF */

    (void)salt;
    (void)secretRef;
    (void)secretNoUse;
    return WH_ERROR_OK;
}
#endif /* TEST_HKDF || TEST_CMAC_KDF */

#ifdef TEST_RSA
static int _RsaSoftKey(RsaKey* sw)
{
    WH_TEST_RETURN_ON_FAIL(wc_InitRsaKey_ex(sw, NULL, INVALID_DEVID));
    return wh_Crypto_RsaDeserializeKeyDer(_mock.keyLen[MOCK_RSA],
                                          _mock.key[MOCK_RSA], sw);
}

static int _RsaFunction(whClientContext* c, whKeyId keyId, int type,
                        const uint8_t* in, uint8_t* out, uint16_t* outLen)
{
    RsaKey key[1];
    int    ret;

    ret = wc_InitRsaKey_ex(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wh_Client_RsaSetKeyId(key, keyId);
        if (ret == 0) {
            ret = wh_Client_RsaFunction(c, key, type, in, TEST_RSA_SZ, out,
                                        outLen);
        }
        wc_FreeRsaKey(key);
    }
    return ret;
}

static int _whTest_PortKeyRsa(TestCtx* t)
{
    whClientContext* c = t->client;
    RsaKey           sw[1];
    RsaKey           key[1];
    uint8_t          in[TEST_RSA_SZ];
    uint8_t          exp[TEST_RSA_SZ];
    uint8_t          out[TEST_RSA_SZ];
    uint8_t          plain[TEST_RSA_SZ];
    word32           expLen;
    uint16_t         outLen;
    int              size;
    MockMark         mark;
    const int        types[] = {RSA_PUBLIC_ENCRYPT, RSA_PUBLIC_DECRYPT,
                                RSA_PRIVATE_ENCRYPT, RSA_PRIVATE_DECRYPT};
    int              byValue;
    int              ret;
    int              i;

    WH_TEST_RETURN_ON_FAIL(
        _RegisterKind(t, MOCK_RSA, USAGE_ALL, WH_NVM_FLAGS_USAGE_VERIFY));
    WH_TEST_RETURN_ON_FAIL(_RsaSoftKey(sw));

    /* An input below the modulus */
    _Pattern(in, sizeof(in), 0x37);
    in[0] = 0;

    for (byValue = 0; byValue < 2; byValue++) {
        whKeyId keyId =
            PORTKEY(byValue ? MOCK_ID_B(MOCK_RSA) : MOCK_ID_A(MOCK_RSA));

        expLen = sizeof(exp);
        WH_TEST_RETURN_ON_FAIL(wc_RsaFunction(in, sizeof(in), exp, &expLen,
                                              RSA_PRIVATE_DECRYPT, sw, _rng));
        _Mark(&mark);
        outLen = sizeof(out);
        WH_TEST_RETURN_ON_FAIL(
            _RsaFunction(c, keyId, RSA_PRIVATE_DECRYPT, in, out, &outLen));
        WH_TEST_ASSERT_RETURN(outLen == expLen);
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);
        CHECK_RAN(mark, byValue);

        outLen = sizeof(out);
        WH_TEST_RETURN_ON_FAIL(
            _RsaFunction(c, keyId, RSA_PRIVATE_ENCRYPT, in, out, &outLen));
        WH_TEST_ASSERT_RETURN(outLen == expLen);
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);

        outLen = sizeof(plain);
        WH_TEST_RETURN_ON_FAIL(
            _RsaFunction(c, keyId, RSA_PUBLIC_DECRYPT, exp, plain, &outLen));
        WH_TEST_ASSERT_RETURN(outLen == sizeof(in));
        WH_TEST_ASSERT_RETURN(memcmp(plain, in, sizeof(in)) == 0);
        outLen = sizeof(plain);
        WH_TEST_RETURN_ON_FAIL(
            _RsaFunction(c, keyId, RSA_PUBLIC_ENCRYPT, exp, plain, &outLen));
        WH_TEST_ASSERT_RETURN(memcmp(plain, in, sizeof(in)) == 0);

        /* The key size, which wolfCrypt asks for before it pads */
        WH_TEST_RETURN_ON_FAIL(wc_InitRsaKey_ex(key, NULL, INVALID_DEVID));
        WH_TEST_RETURN_ON_FAIL(wh_Client_RsaSetKeyId(key, keyId));
        size = 0;
        WH_TEST_RETURN_ON_FAIL(wh_Client_RsaGetSize(c, key, &size));
        WH_TEST_ASSERT_RETURN(size == TEST_RSA_SZ);
        wc_FreeRsaKey(key);

        /* The wolfCrypt API also works, because the client's crypto callback
         * sends the port keyId */
        WH_TEST_RETURN_ON_FAIL(wc_InitRsaKey_ex(key, NULL, c->devId));
        WH_TEST_RETURN_ON_FAIL(wh_Client_RsaSetKeyId(key, keyId));
        ret = wc_RsaSSL_Sign(_hash, sizeof(_hash), out, sizeof(out), key, _rng);
        wc_FreeRsaKey(key);
        WH_TEST_ASSERT_RETURN(ret == TEST_RSA_SZ);
        ret = wc_RsaSSL_Verify(out, TEST_RSA_SZ, plain, sizeof(plain), sw);
        WH_TEST_ASSERT_RETURN(ret == (int)sizeof(_hash));
        WH_TEST_ASSERT_RETURN(memcmp(plain, _hash, sizeof(_hash)) == 0);
    }

    /* A verify-only key runs the public decrypt of a verify, and its size is
     * no secret. It cannot sign, decrypt or encrypt */
    _Mark(&mark);
    outLen = sizeof(plain);
    WH_TEST_RETURN_ON_FAIL(_RsaFunction(c, PORTKEY(MOCK_ID_C(MOCK_RSA)),
                                        RSA_PUBLIC_DECRYPT, exp, plain,
                                        &outLen));
    WH_TEST_ASSERT_RETURN(memcmp(plain, in, sizeof(in)) == 0);
    WH_TEST_RETURN_ON_FAIL(wc_InitRsaKey_ex(key, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_RsaSetKeyId(key, PORTKEY(MOCK_ID_C(MOCK_RSA))));
    WH_TEST_RETURN_ON_FAIL(wh_Client_RsaGetSize(c, key, &size));
    wc_FreeRsaKey(key);
    _Mark(&mark);
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _RsaFunction(c, PORTKEY(MOCK_ID_C(MOCK_RSA)),
                                       RSA_PRIVATE_ENCRYPT, in, out, &outLen));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _RsaFunction(c, PORTKEY(MOCK_ID_C(MOCK_RSA)),
                                       RSA_PRIVATE_DECRYPT, in, out, &outLen));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _RsaFunction(c, PORTKEY(MOCK_ID_C(MOCK_RSA)),
                                       RSA_PUBLIC_ENCRYPT, in, out, &outLen));
    CHECK_NOT_RAN(mark);

    /* If the port leaves the key reference to software, every operation
     * fails */
    _mock.decline = 1;
    for (i = 0; i < (int)(sizeof(types) / sizeof(types[0])); i++) {
        outLen = sizeof(out);
        WH_TEST_ASSERT_RETURN(0 != _RsaFunction(c, PORTKEY(MOCK_ID_A(MOCK_RSA)),
                                                types[i], in, out, &outLen));
    }
    _mock.decline = 0;

    wc_FreeRsaKey(sw);
    return WH_ERROR_OK;
}
#endif /* TEST_RSA */

#ifdef TEST_ECC
static int _EccSoftKey(ecc_key* sw)
{
    WH_TEST_RETURN_ON_FAIL(wc_ecc_init_ex(sw, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Crypto_EccDeserializeKeyDer(
        _mock.key[MOCK_ECC], _mock.keyLen[MOCK_ECC], sw));
    return wc_ecc_set_rng(sw, _rng);
}

/* A client ECC key that names keyId and holds no key material */
static int _EccStart(ecc_key* key, whKeyId keyId)
{
    int ret;

    ret = wc_ecc_init_ex(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wh_Client_EccSetKeyId(key, keyId);
    }
    return ret;
}

static int _EccSign(whClientContext* c, whKeyId keyId, uint8_t* sig,
                    uint16_t* sigLen)
{
    ecc_key key[1];
    int     ret;

    ret = _EccStart(key, keyId);
    if (ret == 0) {
        ret = wh_Client_EccSign(c, key, _hash, sizeof(_hash), sig, sigLen);
        wc_ecc_free(key);
    }
    return ret;
}

static int _EccVerify(whClientContext* c, whKeyId keyId, const uint8_t* sig,
                      uint16_t sigLen, int* res)
{
    ecc_key key[1];
    int     ret;

    ret = _EccStart(key, keyId);
    if (ret == 0) {
        ret =
            wh_Client_EccVerify(c, key, sig, sigLen, _hash, sizeof(_hash), res);
        wc_ecc_free(key);
    }
    return ret;
}

/* An ID of 0 uses the key material in localPriv or localPub, which the client
 * sends */
static int _Ecdh(whClientContext* c, whKeyId privId, ecc_key* localPriv,
                 whKeyId pubId, ecc_key* localPub, uint8_t* out,
                 uint16_t* outLen)
{
    ecc_key priv[1];
    ecc_key pub[1];
    int     ret;

    ret = _EccStart(priv, privId);
    if (ret == 0) {
        ret = _EccStart(pub, pubId);
        if (ret == 0) {
            ret = wh_Client_EccSharedSecret(
                c, WH_KEYID_ISERASED(privId) ? localPriv : priv,
                WH_KEYID_ISERASED(pubId) ? localPub : pub, out, outLen);
            wc_ecc_free(pub);
        }
        wc_ecc_free(priv);
    }
    return ret;
}

static int _whTest_PortKeyEcc(TestCtx* t)
{
    whClientContext* c = t->client;
    ecc_key          sw[1];
    ecc_key          peer[1];
    ecc_key          key[1];
    uint8_t          sig[TEST_ECC_SIG_SZ];
    uint8_t          swSig[TEST_ECC_SIG_SZ];
    word32           swSigLen = sizeof(swSig);
    uint16_t         sigLen;
    word32           wcSigLen;
    uint8_t          exp[32];
    word32           expLen = sizeof(exp);
    uint8_t          out[32];
    uint16_t         outLen;
    uint8_t          expPub[TEST_ECC_PUB_SZ];
    word32           expPubLen = sizeof(expPub);
    uint8_t          pub[TEST_ECC_PUB_SZ];
    uint16_t         pubLen;
    MockMark         mark;
    int              res;
    int              byValue;

    WH_TEST_RETURN_ON_FAIL(
        _RegisterKind(t, MOCK_ECC, USAGE_ALL, WH_NVM_FLAGS_USAGE_VERIFY));
    WH_TEST_RETURN_ON_FAIL(_EccSoftKey(sw));

    WH_TEST_RETURN_ON_FAIL(
        wc_ecc_sign_hash(_hash, sizeof(_hash), swSig, &swSigLen, _rng, sw));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_init_ex(peer, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_make_key(_rng, 32, peer));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_set_rng(peer, _rng));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_shared_secret(sw, peer, exp, &expLen));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_export_x963(sw, expPub, &expPubLen));

    for (byValue = 0; byValue < 2; byValue++) {
        whKeyId keyId =
            PORTKEY(byValue ? MOCK_ID_B(MOCK_ECC) : MOCK_ID_A(MOCK_ECC));

        _Mark(&mark);
        sigLen = sizeof(sig);
        WH_TEST_RETURN_ON_FAIL(_EccSign(c, keyId, sig, &sigLen));
        CHECK_RAN(mark, byValue);
        res = 0;
        WH_TEST_RETURN_ON_FAIL(
            wc_ecc_verify_hash(sig, sigLen, _hash, sizeof(_hash), &res, sw));
        WH_TEST_ASSERT_RETURN(res == 1);

        /* The wolfCrypt API also works, because the client's crypto callback
         * sends the port keyId */
        WH_TEST_RETURN_ON_FAIL(wc_ecc_init_ex(key, NULL, c->devId));
        WH_TEST_RETURN_ON_FAIL(wh_Client_EccSetKeyId(key, keyId));
        wcSigLen = sizeof(sig);
        WH_TEST_RETURN_ON_FAIL(
            wc_ecc_sign_hash(_hash, sizeof(_hash), sig, &wcSigLen, _rng, key));
        wc_ecc_free(key);
        res = 0;
        WH_TEST_RETURN_ON_FAIL(
            wc_ecc_verify_hash(sig, wcSigLen, _hash, sizeof(_hash), &res, sw));
        WH_TEST_ASSERT_RETURN(res == 1);

        _Mark(&mark);
        res = 0;
        WH_TEST_RETURN_ON_FAIL(
            _EccVerify(c, keyId, swSig, (uint16_t)swSigLen, &res));
        WH_TEST_ASSERT_RETURN(res == 1);
        CHECK_RAN(mark, byValue);
        swSig[swSigLen - 1] ^= 0x01;
        res = 1;
        (void)_EccVerify(c, keyId, swSig, (uint16_t)swSigLen, &res);
        WH_TEST_ASSERT_RETURN(res == 0);
        swSig[swSigLen - 1] ^= 0x01;

        _Mark(&mark);
        outLen = sizeof(out);
        WH_TEST_RETURN_ON_FAIL(
            _Ecdh(c, keyId, NULL, WH_KEYID_ERASED, peer, out, &outLen));
        WH_TEST_ASSERT_RETURN(outLen == expLen);
        WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);
        CHECK_RAN(mark, byValue);
    }

    /* The public key can be a by-value port key. It needs only some ECC
     * usage */
    _Mark(&mark);
    outLen = sizeof(out);
    WH_TEST_RETURN_ON_FAIL(_Ecdh(c, WH_KEYID_ERASED, peer,
                                 PORTKEY(MOCK_ID_B(MOCK_ECC)), NULL, out,
                                 &outLen));
    WH_TEST_ASSERT_RETURN(outLen == expLen);
    WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);
    CHECK_RAN(mark, 1);

    /* A public key by reference has no point, so the server refuses it */
    _Mark(&mark);
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          _Ecdh(c, WH_KEYID_ERASED, peer,
                                PORTKEY(MOCK_ID_A(MOCK_ECC)), NULL, out,
                                &outLen));
    CHECK_NOT_RAN(mark);

    /* The public point and the key check use the key bytes, so only the
     * by-value key works */
    WH_TEST_RETURN_ON_FAIL(_EccStart(key, PORTKEY(MOCK_ID_B(MOCK_ECC))));
    pubLen = sizeof(pub);
    WH_TEST_RETURN_ON_FAIL(wh_Client_EccMakePub(c, key, pub, &pubLen));
    WH_TEST_ASSERT_RETURN(pubLen == expPubLen);
    WH_TEST_ASSERT_RETURN(memcmp(pub, expPub, expPubLen) == 0);
#ifdef HAVE_ECC_CHECK_KEY
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_EccCheckPubKey(c, key, expPub, (uint16_t)expPubLen, 1, 1));
#endif
    wc_ecc_free(key);
    _Mark(&mark);
    WH_TEST_RETURN_ON_FAIL(_EccStart(key, PORTKEY(MOCK_ID_A(MOCK_ECC))));
    pubLen = sizeof(pub);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          wh_Client_EccMakePub(c, key, pub, &pubLen));
#ifdef HAVE_ECC_CHECK_KEY
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Client_EccCheckPubKey(c, key, expPub, (uint16_t)expPubLen, 1, 1));
#endif
    wc_ecc_free(key);
    CHECK_NOT_RAN(mark);

    /* The verify-only key cannot sign or derive */
    res = 0;
    WH_TEST_RETURN_ON_FAIL(_EccVerify(c, PORTKEY(MOCK_ID_C(MOCK_ECC)), swSig,
                                      (uint16_t)swSigLen, &res));
    WH_TEST_ASSERT_RETURN(res == 1);
    _Mark(&mark);
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_USAGE ==
        _EccSign(c, PORTKEY(MOCK_ID_C(MOCK_ECC)), sig, &sigLen));
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _Ecdh(c, PORTKEY(MOCK_ID_C(MOCK_ECC)), NULL,
                                WH_KEYID_ERASED, peer, out, &outLen));
    CHECK_NOT_RAN(mark);

    /* If the port leaves the key reference to software, the requests fail */
    _mock.decline = 1;
    sigLen        = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        0 != _EccSign(c, PORTKEY(MOCK_ID_A(MOCK_ECC)), sig, &sigLen));
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(0 != _Ecdh(c, PORTKEY(MOCK_ID_A(MOCK_ECC)), NULL,
                                     WH_KEYID_ERASED, peer, out, &outLen));
    res = 0;
    if (_EccVerify(c, PORTKEY(MOCK_ID_A(MOCK_ECC)), swSig, (uint16_t)swSigLen,
                   &res) == 0) {
        WH_TEST_ASSERT_RETURN(res == 0);
    }
    _mock.decline = 0;

    wc_ecc_free(peer);
    wc_ecc_free(sw);
    return WH_ERROR_OK;
}
#endif /* TEST_ECC */

#ifdef TEST_ED25519
/* A client Ed25519 key that names keyId and holds no key material */
static int _Ed25519Start(ed25519_key* key, whKeyId keyId)
{
    int ret;

    ret = wc_ed25519_init_ex(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wh_Client_Ed25519SetKeyId(key, keyId);
    }
    return ret;
}

static int _Ed25519Sign(whClientContext* c, whKeyId keyId, int dma,
                        uint8_t* sig, uint32_t* sigLen)
{
    ed25519_key key[1];
    int         ret;

    ret = _Ed25519Start(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret = wh_Client_Ed25519SignDma(c, key, _msg, sizeof(_msg),
                                           (uint8_t)Ed25519, NULL, 0, sig,
                                           sigLen);
        }
        else
#endif
        {
            ret = wh_Client_Ed25519Sign(c, key, _msg, sizeof(_msg),
                                        (uint8_t)Ed25519, NULL, 0, sig, sigLen);
        }
        (void)dma;
        wc_ed25519_free(key);
    }
    return ret;
}

static int _Ed25519Verify(whClientContext* c, whKeyId keyId, int dma,
                          const uint8_t* sig, uint32_t sigLen, int* res)
{
    ed25519_key key[1];
    int         ret;

    ret = _Ed25519Start(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret = wh_Client_Ed25519VerifyDma(c, key, sig, sigLen, _msg,
                                             sizeof(_msg), (uint8_t)Ed25519,
                                             NULL, 0, res);
        }
        else
#endif
        {
            ret =
                wh_Client_Ed25519Verify(c, key, sig, sigLen, _msg, sizeof(_msg),
                                        (uint8_t)Ed25519, NULL, 0, res);
        }
        (void)dma;
        wc_ed25519_free(key);
    }
    return ret;
}

static int _whTest_PortKeyEd25519(TestCtx* t)
{
    whClientContext*       c = t->client;
    ed25519_key            sw[1];
    uint8_t                exp[ED25519_SIG_SIZE];
    word32                 expLen = sizeof(exp);
    WH_DMA_ALIGNED uint8_t sig[WH_DMA_PAD_SIZE(ED25519_SIG_SIZE)];
    uint32_t               sigLen;
    MockMark               mark;
    int                    res;
    int                    dma;
    int                    byValue;

    WH_TEST_RETURN_ON_FAIL(_RegisterKind(t, MOCK_ED25519, USAGE_SIGN_VERIFY,
                                         WH_NVM_FLAGS_USAGE_VERIFY));

    /* Ed25519 signatures are deterministic, so they match software */
    WH_TEST_RETURN_ON_FAIL(wc_ed25519_init_ex(sw, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Crypto_Ed25519DeserializeKeyDer(
        _mock.key[MOCK_ED25519], _mock.keyLen[MOCK_ED25519], sw));
    WH_TEST_RETURN_ON_FAIL(
        wc_ed25519_sign_msg(_msg, sizeof(_msg), exp, &expLen, sw));
    wc_ed25519_free(sw);

    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        for (byValue = 0; byValue < 2; byValue++) {
            whKeyId keyId = PORTKEY(byValue ? MOCK_ID_B(MOCK_ED25519)
                                            : MOCK_ID_A(MOCK_ED25519));

            _Mark(&mark);
            sigLen = ED25519_SIG_SIZE;
            WH_TEST_RETURN_ON_FAIL(_Ed25519Sign(c, keyId, dma, sig, &sigLen));
            WH_TEST_ASSERT_RETURN(sigLen == expLen);
            WH_TEST_ASSERT_RETURN(memcmp(sig, exp, expLen) == 0);
            CHECK_RAN(mark, byValue);

            _Mark(&mark);
            res = 0;
            WH_TEST_RETURN_ON_FAIL(
                _Ed25519Verify(c, keyId, dma, exp, expLen, &res));
            WH_TEST_ASSERT_RETURN(res == 1);
            CHECK_RAN(mark, byValue);
            exp[0] ^= 0x01;
            res = 1;
            (void)_Ed25519Verify(c, keyId, dma, exp, expLen, &res);
            WH_TEST_ASSERT_RETURN(res == 0);
            exp[0] ^= 0x01;
        }

        /* The verify-only key cannot sign */
        res = 0;
        WH_TEST_RETURN_ON_FAIL(_Ed25519Verify(
            c, PORTKEY(MOCK_ID_C(MOCK_ED25519)), dma, exp, expLen, &res));
        WH_TEST_ASSERT_RETURN(res == 1);
        _Mark(&mark);
        sigLen = ED25519_SIG_SIZE;
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _Ed25519Sign(c, PORTKEY(MOCK_ID_C(MOCK_ED25519)),
                                           dma, sig, &sigLen));
        CHECK_NOT_RAN(mark);

        /* If the port leaves the key reference to software, the request
         * fails */
        _mock.decline = 1;
        sigLen        = ED25519_SIG_SIZE;
        WH_TEST_ASSERT_RETURN(0 !=
                              _Ed25519Sign(c, PORTKEY(MOCK_ID_A(MOCK_ED25519)),
                                           dma, sig, &sigLen));
        res = 0;
        if (_Ed25519Verify(c, PORTKEY(MOCK_ID_A(MOCK_ED25519)), dma, exp,
                           expLen, &res) == 0) {
            WH_TEST_ASSERT_RETURN(res == 0);
        }
        _mock.decline = 0;
    }
    return WH_ERROR_OK;
}
#endif /* TEST_ED25519 */

#ifdef TEST_CURVE25519
/* A Curve25519 key cannot hold a key reference, so X25519 takes a by-value key
 * and refuses a key accessed by reference */
static int _whTest_PortKeyCurve25519(TestCtx* t)
{
    whClientContext* c = t->client;
    curve25519_key   sw[1];
    curve25519_key   peer[1];
    curve25519_key   key[1];
    uint8_t          exp[CURVE25519_KEYSIZE];
    word32           expLen = sizeof(exp);
    uint8_t          out[CURVE25519_KEYSIZE];
    uint16_t         outLen;
    MockMark         mark;

    /* C is by value, so only its usage can refuse it */
    WH_TEST_RETURN_ON_FAIL(_Reboot(t));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_A(MOCK_X25519),
                                     WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_REF));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_B(MOCK_X25519),
                                     WH_KEYUSER_GLOBAL,
                                     WH_NVM_FLAGS_USAGE_DERIVE, BY_VALUE));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_C(MOCK_X25519),
                                     WH_KEYUSER_GLOBAL, WH_NVM_FLAGS_USAGE_SIGN,
                                     BY_VALUE));

    WH_TEST_RETURN_ON_FAIL(wc_curve25519_init_ex(sw, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Crypto_Curve25519DeserializeKey(
        _mock.key[MOCK_X25519], _mock.keyLen[MOCK_X25519], sw));
    WH_TEST_RETURN_ON_FAIL(wc_curve25519_init_ex(peer, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(
        wc_curve25519_make_key(_rng, CURVE25519_KEYSIZE, peer));
#ifdef WOLFSSL_CURVE25519_BLINDING
    WH_TEST_RETURN_ON_FAIL(wc_curve25519_set_rng(sw, _rng));
#endif
    WH_TEST_RETURN_ON_FAIL(wc_curve25519_shared_secret_ex(
        sw, peer, exp, &expLen, EC25519_LITTLE_ENDIAN));
    wc_curve25519_free(sw);

    WH_TEST_RETURN_ON_FAIL(wc_curve25519_init_ex(key, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_Curve25519SetKeyId(key, PORTKEY(MOCK_ID_B(MOCK_X25519))));
    _Mark(&mark);
    outLen = sizeof(out);
    WH_TEST_RETURN_ON_FAIL(wh_Client_Curve25519SharedSecret(
        c, key, peer, EC25519_LITTLE_ENDIAN, out, &outLen));
    WH_TEST_ASSERT_RETURN(outLen == expLen);
    WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);
    CHECK_RAN(mark, 1);

    /* The port key as the public key */
    _Mark(&mark);
    memset(out, 0, sizeof(out));
    outLen = sizeof(out);
    WH_TEST_RETURN_ON_FAIL(wh_Client_Curve25519SharedSecret(
        c, peer, key, EC25519_LITTLE_ENDIAN, out, &outLen));
    WH_TEST_ASSERT_RETURN(outLen == expLen);
    WH_TEST_ASSERT_RETURN(memcmp(out, exp, expLen) == 0);
    CHECK_RAN(mark, 1);

    _Mark(&mark);
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_Curve25519SetKeyId(key, PORTKEY(MOCK_ID_A(MOCK_X25519))));
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Client_Curve25519SharedSecret(c, key, peer, EC25519_LITTLE_ENDIAN,
                                         out, &outLen));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_Curve25519SetKeyId(key, PORTKEY(MOCK_ID_C(MOCK_X25519))));
    outLen = sizeof(out);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_USAGE ==
        wh_Client_Curve25519SharedSecret(c, key, peer, EC25519_LITTLE_ENDIAN,
                                         out, &outLen));
    CHECK_NOT_RAN(mark);

    wc_curve25519_free(key);
    wc_curve25519_free(peer);
    return WH_ERROR_OK;
}
#endif /* TEST_CURVE25519 */

#ifdef TEST_MLDSA
/* A client ML-DSA key that names keyId and holds no key material */
static int _MlDsaStart(wc_MlDsaKey* key, whKeyId keyId)
{
    int ret;

    ret = wc_MlDsaKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, WC_ML_DSA_44);
    }
    if (ret == 0) {
        ret = wh_Client_MlDsaSetKeyId(key, keyId);
    }
    return ret;
}

static int _MlDsaSign(whClientContext* c, wc_MlDsaKey* key, whKeyId keyId,
                      int dma, uint8_t* sig, word32* sigLen)
{
    int ret;

    ret = _MlDsaStart(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret = wh_Client_MlDsaSignDma(c, _msg, sizeof(_msg), sig, sigLen,
                                         key, NULL, 0, WC_HASH_TYPE_NONE);
        }
        else
#endif
        {
            ret = wh_Client_MlDsaSign(c, _msg, sizeof(_msg), sig, sigLen, key,
                                      NULL, 0, WC_HASH_TYPE_NONE);
        }
        (void)dma;
        wc_MlDsaKey_Free(key);
    }
    return ret;
}

static int _MlDsaVerify(whClientContext* c, wc_MlDsaKey* key, whKeyId keyId,
                        int dma, const uint8_t* sig, word32 sigLen, int* res)
{
    int ret;

    ret = _MlDsaStart(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret =
                wh_Client_MlDsaVerifyDma(c, sig, sigLen, _msg, sizeof(_msg),
                                         res, key, NULL, 0, WC_HASH_TYPE_NONE);
        }
        else
#endif
        {
            ret = wh_Client_MlDsaVerify(c, sig, sigLen, _msg, sizeof(_msg), res,
                                        key, NULL, 0, WC_HASH_TYPE_NONE);
        }
        (void)dma;
        wc_MlDsaKey_Free(key);
    }
    return ret;
}

static int _whTest_PortKeyMlDsa(TestCtx* t)
{
    whClientContext* c = t->client;
    /* Too large for the stack of a small target */
    static wc_MlDsaKey            sw[1];
    static wc_MlDsaKey            key[1];
    static uint8_t                swSig[WC_MLDSA_44_SIG_SIZE];
    static WH_DMA_ALIGNED uint8_t sig[WH_DMA_PAD_SIZE(WC_MLDSA_44_SIG_SIZE)];
    word32                        swSigLen = sizeof(swSig);
    word32                        sigLen;
    MockMark                      mark;
    int                           res;
    int                           dma;
    int                           byValue;

    WH_TEST_RETURN_ON_FAIL(_RegisterKind(t, MOCK_MLDSA, USAGE_SIGN_VERIFY,
                                         WH_NVM_FLAGS_USAGE_VERIFY));
    WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_Init(sw, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Crypto_MlDsaDeserializeKeyDer(
        _mock.key[MOCK_MLDSA], _mock.keyLen[MOCK_MLDSA], sw));
    WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_SignCtx(sw, NULL, 0, swSig, &swSigLen,
                                               _msg, sizeof(_msg), _rng));

    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        for (byValue = 0; byValue < 2; byValue++) {
            whKeyId keyId = PORTKEY(byValue ? MOCK_ID_B(MOCK_MLDSA)
                                            : MOCK_ID_A(MOCK_MLDSA));

            _Mark(&mark);
            sigLen = WC_MLDSA_44_SIG_SIZE;
            WH_TEST_RETURN_ON_FAIL(
                _MlDsaSign(c, key, keyId, dma, sig, &sigLen));
            CHECK_RAN(mark, byValue);
            res = 0;
            WH_TEST_RETURN_ON_FAIL(wc_MlDsaKey_VerifyCtx(
                sw, sig, sigLen, NULL, 0, _msg, sizeof(_msg), &res));
            WH_TEST_ASSERT_RETURN(res == 1);

            _Mark(&mark);
            res = 0;
            WH_TEST_RETURN_ON_FAIL(
                _MlDsaVerify(c, key, keyId, dma, swSig, swSigLen, &res));
            WH_TEST_ASSERT_RETURN(res == 1);
            CHECK_RAN(mark, byValue);
            swSig[0] ^= 0x01;
            res = 1;
            (void)_MlDsaVerify(c, key, keyId, dma, swSig, swSigLen, &res);
            WH_TEST_ASSERT_RETURN(res == 0);
            swSig[0] ^= 0x01;
        }

        /* The verify-only key cannot sign */
        res = 0;
        WH_TEST_RETURN_ON_FAIL(_MlDsaVerify(c, key,
                                            PORTKEY(MOCK_ID_C(MOCK_MLDSA)), dma,
                                            swSig, swSigLen, &res));
        WH_TEST_ASSERT_RETURN(res == 1);
        _Mark(&mark);
        sigLen = WC_MLDSA_44_SIG_SIZE;
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _MlDsaSign(c, key, PORTKEY(MOCK_ID_C(MOCK_MLDSA)),
                                         dma, sig, &sigLen));
        CHECK_NOT_RAN(mark);

        /* If the port leaves the key reference to software, the request
         * fails */
        _mock.decline = 1;
        sigLen        = WC_MLDSA_44_SIG_SIZE;
        WH_TEST_ASSERT_RETURN(0 != _MlDsaSign(c, key,
                                              PORTKEY(MOCK_ID_A(MOCK_MLDSA)),
                                              dma, sig, &sigLen));
        res = 0;
        if (_MlDsaVerify(c, key, PORTKEY(MOCK_ID_A(MOCK_MLDSA)), dma, swSig,
                         swSigLen, &res) == 0) {
            WH_TEST_ASSERT_RETURN(res == 0);
        }
        _mock.decline = 0;
    }

    wc_MlDsaKey_Free(sw);
    return WH_ERROR_OK;
}
#endif /* TEST_MLDSA */

#ifdef TEST_MLKEM
/* A client ML-KEM key that names keyId and holds no key material */
static int _MlKemStart(MlKemKey* key, whKeyId keyId)
{
    int ret;

    ret = wc_MlKemKey_Init(key, WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wh_Client_MlKemSetKeyId(key, keyId);
    }
    return ret;
}

static int _MlKemEncaps(whClientContext* c, whKeyId keyId, int dma, uint8_t* ct,
                        uint32_t* ctLen, uint8_t* ss, uint32_t* ssLen)
{
    MlKemKey key[1];
    int      ret;

    ret = _MlKemStart(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret = wh_Client_MlKemEncapsulateDma(c, key, ct, ctLen, ss, ssLen);
        }
        else
#endif
        {
            ret = wh_Client_MlKemEncapsulate(c, key, ct, ctLen, ss, ssLen);
        }
        (void)dma;
        wc_MlKemKey_Free(key);
    }
    return ret;
}

static int _MlKemDecaps(whClientContext* c, whKeyId keyId, int dma,
                        const uint8_t* ct, uint32_t ctLen, uint8_t* ss,
                        uint32_t* ssLen)
{
    MlKemKey key[1];
    int      ret;

    ret = _MlKemStart(key, keyId);
    if (ret == 0) {
#ifdef WOLFHSM_CFG_DMA
        if (dma) {
            ret = wh_Client_MlKemDecapsulateDma(c, key, ct, ctLen, ss, ssLen);
        }
        else
#endif
        {
            ret = wh_Client_MlKemDecapsulate(c, key, ct, ctLen, ss, ssLen);
        }
        (void)dma;
        wc_MlKemKey_Free(key);
    }
    return ret;
}

static int _whTest_PortKeyMlKem(TestCtx* t)
{
    whClientContext*       c = t->client;
    MlKemKey               sw[1];
    uint8_t                swCt[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
    uint8_t                swSs[WC_ML_KEM_SS_SZ];
    WH_DMA_ALIGNED uint8_t ct[WH_DMA_PAD_SIZE(WC_ML_KEM_512_CIPHER_TEXT_SIZE)];
    uint8_t                ss[WC_ML_KEM_SS_SZ];
    uint8_t                exp[WC_ML_KEM_SS_SZ];
    uint32_t               ctLen;
    uint32_t               ssLen;
    MockMark               mark;
    int                    dma;
    int                    byValue;

    /* Both directions need derive usage */
    WH_TEST_RETURN_ON_FAIL(_RegisterKind(
        t, MOCK_MLKEM, WH_NVM_FLAGS_USAGE_DERIVE, WH_NVM_FLAGS_USAGE_SIGN));
    WH_TEST_RETURN_ON_FAIL(
        wc_MlKemKey_Init(sw, WC_ML_KEM_512, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Crypto_MlKemDeserializeKey(
        _mock.key[MOCK_MLKEM], _mock.keyLen[MOCK_MLKEM], sw));
    WH_TEST_RETURN_ON_FAIL(wc_MlKemKey_Encapsulate(sw, swCt, swSs, _rng));

    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        for (byValue = 0; byValue < 2; byValue++) {
            whKeyId keyId = PORTKEY(byValue ? MOCK_ID_B(MOCK_MLKEM)
                                            : MOCK_ID_A(MOCK_MLKEM));

            _Mark(&mark);
            memset(ss, 0, sizeof(ss));
            ssLen = sizeof(ss);
            WH_TEST_RETURN_ON_FAIL(
                _MlKemDecaps(c, keyId, dma, swCt, sizeof(swCt), ss, &ssLen));
            WH_TEST_ASSERT_RETURN(ssLen == sizeof(swSs));
            WH_TEST_ASSERT_RETURN(memcmp(ss, swSs, sizeof(swSs)) == 0);
            CHECK_RAN(mark, byValue);

            _Mark(&mark);
            ctLen = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
            ssLen = sizeof(ss);
            WH_TEST_RETURN_ON_FAIL(
                _MlKemEncaps(c, keyId, dma, ct, &ctLen, ss, &ssLen));
            WH_TEST_ASSERT_RETURN(ctLen == WC_ML_KEM_512_CIPHER_TEXT_SIZE);
            CHECK_RAN(mark, byValue);
            WH_TEST_RETURN_ON_FAIL(wc_MlKemKey_Decapsulate(sw, exp, ct, ctLen));
            WH_TEST_ASSERT_RETURN(memcmp(ss, exp, sizeof(exp)) == 0);
        }

        _Mark(&mark);
        ssLen = sizeof(ss);
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _MlKemDecaps(c, PORTKEY(MOCK_ID_C(MOCK_MLKEM)),
                                           dma, swCt, sizeof(swCt), ss,
                                           &ssLen));
        ctLen = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
        ssLen = sizeof(ss);
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _MlKemEncaps(c, PORTKEY(MOCK_ID_C(MOCK_MLKEM)),
                                           dma, ct, &ctLen, ss, &ssLen));
        CHECK_NOT_RAN(mark);

        /* If the port leaves the key reference to software, the requests
         * fail */
        _mock.decline = 1;
        ssLen         = sizeof(ss);
        WH_TEST_ASSERT_RETURN(
            0 != _MlKemDecaps(c, PORTKEY(MOCK_ID_A(MOCK_MLKEM)), dma, swCt,
                              sizeof(swCt), ss, &ssLen));
        ctLen = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
        ssLen = sizeof(ss);
        WH_TEST_ASSERT_RETURN(0 != _MlKemEncaps(c,
                                                PORTKEY(MOCK_ID_A(MOCK_MLKEM)),
                                                dma, ct, &ctLen, ss, &ssLen));
        _mock.decline = 0;
    }

    wc_MlKemKey_Free(sw);
    return WH_ERROR_OK;
}
#endif /* TEST_MLKEM */

#ifdef TEST_ECC
/* ECDSA stands in for every request here. The server refuses a fixed key of
 * another client, and a key by reference with software affinity */
static int _whTest_PortKeyPolicy(TestCtx* t)
{
    whClientContext* c = t->client;
    uint8_t          sig[TEST_ECC_SIG_SZ];
    uint16_t         sigLen;
    MockMark         mark;

    WH_TEST_RETURN_ON_FAIL(_Reboot(t));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_A(MOCK_ECC), OTHER_CLIENT_ID,
                                     USAGE_SIGN_VERIFY, BY_REF));
    WH_TEST_RETURN_ON_FAIL(_Register(t, MOCK_ID_B(MOCK_ECC), OTHER_CLIENT_ID,
                                     USAGE_SIGN_VERIFY, BY_VALUE));
    _Mark(&mark);
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_ACCESS ==
        _EccSign(c, PORTKEY(MOCK_ID_A(MOCK_ECC)), sig, &sigLen));
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_ACCESS ==
        _EccSign(c, PORTKEY(MOCK_ID_B(MOCK_ECC)), sig, &sigLen));
    CHECK_NOT_RAN(mark);

#ifdef WOLFHSM_CFG_CRYPTO_AFFINITY
    /* With software affinity a by-value key still runs, but a key used by
     * reference cannot */
    WH_TEST_RETURN_ON_FAIL(
        _RegisterKind(t, MOCK_ECC, USAGE_SIGN_VERIFY, USAGE_SIGN_VERIFY));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_SetCryptoAffinity(c, WH_CRYPTO_AFFINITY_SW));
    _Mark(&mark);
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        _EccSign(c, PORTKEY(MOCK_ID_A(MOCK_ECC)), sig, &sigLen));
    CHECK_NOT_RAN(mark);
    sigLen = sizeof(sig);
    WH_TEST_RETURN_ON_FAIL(
        _EccSign(c, PORTKEY(MOCK_ID_B(MOCK_ECC)), sig, &sigLen));
    CHECK_RAN(mark, 1);
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_SetCryptoAffinity(c, WH_CRYPTO_AFFINITY_HW));
#endif /* WOLFHSM_CFG_CRYPTO_AFFINITY */

    return WH_ERROR_OK;
}

/* The server's record of a port key does not say what kind of key it is, so a
 * client can name any port key in any operation its usage allows. With the
 * wrong kind of key, the port refuses the key reference and the bytes of a
 * by-value key do not decode */
static int _whTest_PortKeyWrongKind(TestCtx* t)
{
    whClientContext* c = t->client;
    uint8_t          sig[TEST_ECC_SIG_SZ];
    uint16_t         sigLen;
    MockMark         mark;

    /* The HMAC key signs, like an ECDSA key */
    WH_TEST_RETURN_ON_FAIL(
        _RegisterKind(t, MOCK_HMAC, USAGE_SIGN_VERIFY, USAGE_SIGN_VERIFY));
    _Mark(&mark);
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        WC_HW_E == _EccSign(c, PORTKEY(MOCK_ID_A(MOCK_HMAC)), sig, &sigLen));
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(
        0 != _EccSign(c, PORTKEY(MOCK_ID_B(MOCK_HMAC)), sig, &sigLen));
    WH_TEST_ASSERT_RETURN(_mock.ops == mark.ops);
    return WH_ERROR_OK;
}

#if defined(WOLFHSM_CFG_PORTKEY_LOAD) && \
    (WOLFHSM_CFG_PORTKEY_MAX_KEY_SIZE >= MOCK_LOAD_MAX)
/* A client loads one of its ECC keys into a port key, which then signs by
 * reference with the usage of the keystore key */
static int _whTest_PortKeyLoadEcc(TestCtx* t)
{
    whClientContext* c = t->client;
    ecc_key          sw[1];
    uint8_t          der[MOCK_LOAD_MAX];
    uint16_t         derLen                  = 0;
    uint8_t          label[WH_NVM_LABEL_LEN] = "ecc source";
    uint16_t         src                     = WH_KEYID_ERASED;
    whPortKeyInfo    info;
    uint8_t          sig[TEST_ECC_SIG_SZ];
    uint16_t         sigLen;
    MockMark         mark;
    int              res;

    WH_TEST_RETURN_ON_FAIL(_Reboot(t));
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_RegisterLoadable(
        t->portKey,
        WH_MAKE_KEYID(WH_KEYTYPE_PORT, WH_KEYUSER_GLOBAL, MOCK_LOAD_ID)));

    /* A key of the client's own, which may only sign */
    WH_TEST_RETURN_ON_FAIL(wc_ecc_init_ex(sw, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wc_ecc_make_key(_rng, 32, sw));
    WH_TEST_RETURN_ON_FAIL(
        wh_Crypto_EccSerializeKeyDer(sw, sizeof(der), der, &derLen));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyCache(
        c, WH_NVM_FLAGS_USAGE_SIGN, label, sizeof(label), der, derLen, &src));

    WH_TEST_RETURN_ON_FAIL(
        wh_Client_PortKeyLoadFromKeystore(c, PORTKEY(MOCK_LOAD_ID), src));
    WH_TEST_ASSERT_RETURN(_mock.loadedLen == derLen);
    memset(&info, 0, sizeof(info));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_PortKeyGetInfo(c, PORTKEY(MOCK_LOAD_ID), &info));
    WH_TEST_ASSERT_RETURN(info.keyBits == (uint32_t)derLen * 8);
    WH_TEST_ASSERT_RETURN(info.flags == WH_NVM_FLAGS_USAGE_SIGN);
    WH_TEST_ASSERT_RETURN(info.owner == CLIENT_ID);

    _Mark(&mark);
    sigLen = sizeof(sig);
    WH_TEST_RETURN_ON_FAIL(_EccSign(c, PORTKEY(MOCK_LOAD_ID), sig, &sigLen));
    CHECK_RAN(mark, 0);
    res = 0;
    WH_TEST_RETURN_ON_FAIL(
        wc_ecc_verify_hash(sig, sigLen, _hash, sizeof(_hash), &res, sw));
    WH_TEST_ASSERT_RETURN(res == 1);

    /* The source key cannot verify, so neither can the port key */
    res = 0;
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _EccVerify(c, PORTKEY(MOCK_LOAD_ID),
                                                       sig, sigLen, &res));

    /* Once cleared, the port key is empty */
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c, PORTKEY(MOCK_LOAD_ID)));
    WH_TEST_ASSERT_RETURN(_mock.loadedLen == 0);
    sigLen = sizeof(sig);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          _EccSign(c, PORTKEY(MOCK_LOAD_ID), sig, &sigLen));

    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));
    wh_Utils_ForceZero(der, sizeof(der));
    wc_ecc_free(sw);
    return WH_ERROR_OK;
}
#define TEST_LOAD_ECC
#endif /* WOLFHSM_CFG_PORTKEY_LOAD && WOLFHSM_CFG_PORTKEY_MAX_KEY_SIZE */
#endif /* TEST_ECC */

#ifdef TEST_LMS
/* An LMS private key changes with every signature, so it has to be a keystore
 * key. LMS requests refuse a port key like any other operation without port
 * key support */
static int _whTest_PortKeyRefused(TestCtx* t)
{
    whClientContext* c = t->client;
    LmsKey           key[1];
    MockMark         mark;

    WH_TEST_RETURN_ON_FAIL(_RegisterKind(t, MOCK_SECRET, USAGE_ALL, USAGE_ALL));
    WH_TEST_RETURN_ON_FAIL(wc_LmsKey_Init(key, NULL, INVALID_DEVID));
    _Mark(&mark);
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_LmsSetKeyId(key, PORTKEY(MOCK_ID_A(MOCK_SECRET))));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == wh_Client_LmsSigsLeftDma(c, key));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_LmsSetKeyId(key, PORTKEY(MOCK_ID_B(MOCK_SECRET))));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == wh_Client_LmsSigsLeftDma(c, key));
    CHECK_NOT_RAN(mark);
    wc_LmsKey_Free(key);
    return WH_ERROR_OK;
}
#endif /* TEST_LMS */

int whTest_PortKeyAlgos(void* ctx)
{
    TestCtx* t = &_testCtx;
    int      ret;

    (void)ctx;

    ret = _Setup(t);
#ifdef TEST_HMAC
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyHmac(t);
    }
#endif
#if defined(TEST_HKDF) || defined(TEST_CMAC_KDF)
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyKdf(t);
    }
#endif
#ifdef TEST_RSA
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyRsa(t);
    }
#endif
#ifdef TEST_ECC
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyEcc(t);
    }
#endif
#ifdef TEST_ED25519
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyEd25519(t);
    }
#endif
#ifdef TEST_CURVE25519
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyCurve25519(t);
    }
#endif
#ifdef TEST_MLDSA
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyMlDsa(t);
    }
#endif
#ifdef TEST_MLKEM
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyMlKem(t);
    }
#endif
#ifdef TEST_ECC
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyPolicy(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyWrongKind(t);
    }
#endif
#ifdef TEST_LOAD_ECC
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyLoadEcc(t);
    }
#endif
#ifdef TEST_LMS
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyRefused(t);
    }
#endif

    _Cleanup(t);

    return ret;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER && \
          !WOLFHSM_CFG_NO_CRYPTO && WOLFHSM_CFG_PORTKEY */
