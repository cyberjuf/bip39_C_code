#include "bip39_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <string>
#include <limits>
#include <climits>
#include <vector>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <unicode/unorm2.h>
#include <unicode/ustring.h>

#include "bip39_wordlist.h"

namespace {

constexpr const char* BASE58_ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
constexpr const char* SECP256K1_N =
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
constexpr unsigned char OPENSSL_SALTED_MAGIC[8] = {'S', 'a', 'l', 't', 'e', 'd', '_', '_'};
constexpr size_t OPENSSL_HEADER_LEN = 16;
constexpr size_t OPENSSL_SALT_LEN = 8;
constexpr int OPENSSL_PBKDF2_ITERS = 10000;

bool normalize_nfkd(const char* input, std::string& output)
{
    if (input == nullptr) return false;
    UErrorCode error = U_ZERO_ERROR;
    int32_t utf16_len = 0;
    u_strFromUTF8(nullptr, 0, &utf16_len, input, -1, &error);
    if (error != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(error)) return false;
    error = U_ZERO_ERROR;
    std::vector<UChar> utf16(static_cast<size_t>(utf16_len) + 1);
    u_strFromUTF8(utf16.data(), static_cast<int32_t>(utf16.size()), nullptr,
                  input, -1, &error);
    if (U_FAILURE(error)) return false;

    const UNormalizer2* nfkd = unorm2_getNFKDInstance(&error);
    if (U_FAILURE(error)) return false;
    error = U_ZERO_ERROR;
    int32_t normalized_len = unorm2_normalize(nfkd, utf16.data(), utf16_len,
                                               nullptr, 0, &error);
    if (error != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(error)) return false;
    error = U_ZERO_ERROR;
    std::vector<UChar> normalized(static_cast<size_t>(normalized_len) + 1);
    unorm2_normalize(nfkd, utf16.data(), utf16_len, normalized.data(),
                     static_cast<int32_t>(normalized.size()), &error);
    if (U_FAILURE(error)) return false;

    error = U_ZERO_ERROR;
    int32_t utf8_len = 0;
    u_strToUTF8(nullptr, 0, &utf8_len, normalized.data(), normalized_len, &error);
    if (error != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(error)) return false;
    error = U_ZERO_ERROR;
    output.resize(static_cast<size_t>(utf8_len));
    u_strToUTF8(output.data(), utf8_len, nullptr, normalized.data(), normalized_len, &error);
    return U_SUCCESS(error);
}

struct BIP_Version {
    int purpose;
    unsigned char prv[4];
    unsigned char pub[4];
};

void bip32_get_master_key(
    const unsigned char* seed,
    unsigned char* out_master_priv,
    unsigned char* out_chain_code)
{
    const char* bip32_key = "Bitcoin seed";
    unsigned int hmac_len = 0;
    unsigned char hmac_result[64];
    if (HMAC(EVP_sha512(), bip32_key, static_cast<int>(strlen(bip32_key)),
             seed, 64, hmac_result, &hmac_len) == nullptr || hmac_len != sizeof(hmac_result)) {
        memset(out_master_priv, 0, 32);
        memset(out_chain_code, 0, 32);
        OPENSSL_cleanse(hmac_result, sizeof(hmac_result));
        return;
    }
    memcpy(out_master_priv, hmac_result, 32);
    memcpy(out_chain_code, hmac_result + 32, 32);
    OPENSSL_cleanse(hmac_result, sizeof(hmac_result));
}

bool compute_child_priv_big_number(
    const unsigned char* IL,
    const unsigned char* parent_priv,
    unsigned char* out_child_priv)
{
    BIGNUM* bn_IL = BN_bin2bn(IL, 32, nullptr);
    BIGNUM* bn_parent = BN_bin2bn(parent_priv, 32, nullptr);
    BIGNUM* bn_p = nullptr;
    BN_hex2bn(&bn_p, SECP256K1_N);
    BIGNUM* bn_child = BN_new();
    BN_CTX* ctx = BN_CTX_new();

    const bool valid = bn_IL != nullptr && bn_parent != nullptr && bn_p != nullptr &&
        bn_child != nullptr && ctx != nullptr && !BN_is_zero(bn_IL) &&
        BN_cmp(bn_IL, bn_p) < 0 && BN_cmp(bn_parent, bn_p) < 0 &&
        !BN_is_zero(bn_parent) && BN_add(bn_child, bn_IL, bn_parent) == 1 &&
        BN_mod(bn_child, bn_child, bn_p, ctx) == 1 && !BN_is_zero(bn_child) &&
        BN_bn2binpad(bn_child, out_child_priv, 32) == 32;

    BN_clear_free(bn_IL);
    BN_clear_free(bn_parent);
    BN_free(bn_p);
    BN_clear_free(bn_child);
    BN_CTX_free(ctx);
    if (!valid) OPENSSL_cleanse(out_child_priv, 32);
    return valid;
}

bool bip32_ckd_priv_hardened(
    const unsigned char* parent_priv,
    const unsigned char* parent_chain,
    unsigned int index,
    unsigned char* out_child_priv,
    unsigned char* out_child_chain)
{
    unsigned char data[1 + 32 + 4];
    unsigned char hmac_result[64];
    unsigned int hmac_len = 0;

    data[0] = 0x00;
    memcpy(data + 1, parent_priv, 32);
    data[33] = static_cast<unsigned char>((index >> 24) & 0xFF);
    data[34] = static_cast<unsigned char>((index >> 16) & 0xFF);
    data[35] = static_cast<unsigned char>((index >> 8) & 0xFF);
    data[36] = static_cast<unsigned char>(index & 0xFF);

    const bool hmac_ok = HMAC(EVP_sha512(), parent_chain, 32, data, sizeof(data),
                              hmac_result, &hmac_len) != nullptr && hmac_len == 64;
    if (!hmac_ok) {
        OPENSSL_cleanse(data, sizeof(data));
        OPENSSL_cleanse(hmac_result, sizeof(hmac_result));
        return false;
    }
    memcpy(out_child_chain, hmac_result + 32, 32);
    const bool valid = compute_child_priv_big_number(hmac_result, parent_priv, out_child_priv);

    OPENSSL_cleanse(data, sizeof(data));
    OPENSSL_cleanse(hmac_result, sizeof(hmac_result));
    if (!valid) OPENSSL_cleanse(out_child_chain, 32);
    return valid;
}

bool get_public_key_and_fingerprint(
    const unsigned char* priv_key,
    unsigned char* out_pub33,
    unsigned char* out_fingerprint)
{
    if (priv_key == nullptr || out_pub33 == nullptr) return false;
    BN_CTX* ctx = BN_CTX_new();
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    EC_POINT* pub_point = group != nullptr ? EC_POINT_new(group) : nullptr;
    BIGNUM* bn_priv = BN_bin2bn(priv_key, 32, nullptr);
    bool ok = ctx != nullptr && group != nullptr && pub_point != nullptr && bn_priv != nullptr &&
        !BN_is_zero(bn_priv) && EC_POINT_mul(group, pub_point, bn_priv, nullptr, nullptr, ctx) == 1 &&
        EC_POINT_point2oct(group, pub_point, POINT_CONVERSION_COMPRESSED, out_pub33, 33, ctx) == 33;
    if (!ok) {
        BN_clear_free(bn_priv);
        EC_POINT_free(pub_point);
        EC_GROUP_free(group);
        BN_CTX_free(ctx);
        OPENSSL_cleanse(out_pub33, 33);
        return false;
    }

    unsigned char sha256_res[32];
    unsigned char ripemd160_res[20];
    unsigned int ripemd160_len = 0;

    sha256_hash(out_pub33, 33, sha256_res);

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    const EVP_MD* rmd = EVP_ripemd160();
    ok = mdctx != nullptr && rmd != nullptr &&
        EVP_DigestInit_ex(mdctx, rmd, nullptr) == 1 &&
        EVP_DigestUpdate(mdctx, sha256_res, 32) == 1 &&
        EVP_DigestFinal_ex(mdctx, ripemd160_res, &ripemd160_len) == 1 && ripemd160_len == 20;

    EVP_MD_CTX_free(mdctx);

    if (out_fingerprint != nullptr) {
        if (ok) memcpy(out_fingerprint, ripemd160_res, 4);
        else OPENSSL_cleanse(out_fingerprint, 4);
    }

    OPENSSL_cleanse(sha256_res, sizeof(sha256_res));
    OPENSSL_cleanse(ripemd160_res, sizeof(ripemd160_res));

    BN_clear_free(bn_priv);
    EC_POINT_free(pub_point);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
    if (!ok) OPENSSL_cleanse(out_pub33, 33);
    return ok;
}

void base58_encode_check(const unsigned char* data, int len, char* out_str)
{
    unsigned char hash1[32], hash2[32], extended[128];

    sha256_hash(data, static_cast<size_t>(len), hash1);
    sha256_hash(hash1, 32, hash2);

    memcpy(extended, data, static_cast<size_t>(len));
    memcpy(extended + len, hash2, 4);
    const int total_len = len + 4;

    unsigned char buf[128] = {0};
    int buf_len = 1;
    for (int i = 0; i < total_len; i++) {
        int carry = extended[i];
        for (int j = 0; j < buf_len; j++) {
            carry += buf[j] * 256;
            buf[j] = static_cast<unsigned char>(carry % 58);
            carry /= 58;
        }
        while (carry > 0) {
            buf[buf_len++] = static_cast<unsigned char>(carry % 58);
            carry /= 58;
        }
    }

    int out_idx = 0;
    for (int i = 0; i < total_len && extended[i] == 0; i++) {
        out_str[out_idx++] = '1';
    }
    for (int i = buf_len - 1; i >= 0; i--) {
        out_str[out_idx++] = BASE58_ALPHABET[buf[i]];
    }
    out_str[out_idx] = '\0';

    OPENSSL_cleanse(extended, sizeof(extended));
}

} // namespace

void sha256_hash(const unsigned char* data, size_t len, unsigned char out_hash[32])
{
    unsigned int hash_len = 0;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    if (len > 0 && data != nullptr) {
        EVP_DigestUpdate(mdctx, data, len);
    }
    EVP_DigestFinal_ex(mdctx, out_hash, &hash_len);
    EVP_MD_CTX_free(mdctx);
}

bool generate_random_entropy(unsigned char out_entropy[32])
{
    if (out_entropy == nullptr) {
        return false;
    }
    return RAND_bytes(out_entropy, 32) == 1;
}

void entropy_to_mnemonic(const unsigned char entropy[32], char* out_mnemonic)
{
    unsigned char hash[32];
    sha256_hash(entropy, 32, hash);

    const unsigned char checksum = hash[0];

    unsigned char bits[34] = {0};
    memcpy(bits, entropy, 32);
    bits[32] = checksum;

    int bit_buffer = 0;
    int bit_count = 0;
    int byte_idx = 0;
    int word_count = 0;

    out_mnemonic[0] = '\0';

    while (word_count < 24) {
        while (bit_count < 11 && byte_idx < 33) {
            bit_buffer = (bit_buffer << 8) | bits[byte_idx];
            bit_count += 8;
            byte_idx++;
        }

        bit_count -= 11;
        const int word_index = (bit_buffer >> bit_count) & 0x7FF;

        strcat(out_mnemonic, bip39_wordlist[word_index]);
        if (word_count < 23) {
            strcat(out_mnemonic, " ");
        }

        word_count++;
    }

    OPENSSL_cleanse(bits, sizeof(bits));
}

int find_word_index(const char* word)
{
    for (int i = 0; i < 2048; i++) {
        if (strcmp(word, bip39_wordlist[i]) == 0) {
            return i;
        }
    }
    return -1;
}

int mnemonic_to_entropy(
    const char* mnemonic,
    unsigned char* out_entropy,
    size_t* out_entropy_len)
{
    if (mnemonic == nullptr || out_entropy == nullptr || out_entropy_len == nullptr) return -4;
    if (strlen(mnemonic) >= 1024) return -3;
    char m_copy[1024];
    strncpy(m_copy, mnemonic, sizeof(m_copy) - 1);
    m_copy[sizeof(m_copy) - 1] = '\0';

    int word_indices[24];
    int word_count = 0;

    char* cursor = m_copy;
    while (*cursor != '\0') {
        while (*cursor != '\0' && isspace(static_cast<unsigned char>(*cursor))) ++cursor;
        if (*cursor == '\0') break;
        char* token = cursor;
        while (*cursor != '\0' && !isspace(static_cast<unsigned char>(*cursor))) ++cursor;
        if (*cursor != '\0') *cursor++ = '\0';
        if (word_count == 24) {
            OPENSSL_cleanse(m_copy, sizeof(m_copy));
            return -3;
        }
        const int idx = find_word_index(token);
        if (idx < 0) {
            OPENSSL_cleanse(m_copy, sizeof(m_copy));
            return -1;
        }

        word_indices[word_count++] = idx;
    }

    if (word_count != 12 && word_count != 24) {
        OPENSSL_cleanse(m_copy, sizeof(m_copy));
        return -3;
    }

    unsigned char bit_buffer[64] = {0};
    const int total_bits = word_count * 11;

    for (int i = 0; i < word_count; i++) {
        for (int b = 0; b < 11; b++) {
            if ((word_indices[i] >> (10 - b)) & 1) {
                const int bit_idx = i * 11 + b;
                bit_buffer[bit_idx / 8] |= static_cast<unsigned char>(1 << (7 - (bit_idx % 8)));
            }
        }
    }

    const int checksum_bits = total_bits / 33;
    const int entropy_bits = total_bits - checksum_bits;
    *out_entropy_len = static_cast<size_t>(entropy_bits / 8);

    memcpy(out_entropy, bit_buffer, *out_entropy_len);

    unsigned char hash[32];
    sha256_hash(out_entropy, *out_entropy_len, hash);

    const unsigned char expected_checksum = static_cast<unsigned char>(hash[0] >> (8 - checksum_bits));
    const unsigned char actual_checksum =
        static_cast<unsigned char>(bit_buffer[*out_entropy_len] >> (8 - checksum_bits));

    OPENSSL_cleanse(m_copy, sizeof(m_copy));
    OPENSSL_cleanse(bit_buffer, sizeof(bit_buffer));

    if (expected_checksum != actual_checksum) {
        return -2;
    }

    return 0;
}

bool bitcoin_mnemonic_to_seed(
    const char* mnemonic,
    const char* passphrase,
    unsigned char out_seed[64])
{
    if (out_seed == nullptr) return false;
    memset(out_seed, 0, 64);
    std::string normalized_mnemonic;
    std::string normalized_passphrase;
    if (!normalize_nfkd(mnemonic, normalized_mnemonic) ||
        !normalize_nfkd(passphrase != nullptr ? passphrase : "", normalized_passphrase) ||
        normalized_mnemonic.size() > static_cast<size_t>(std::numeric_limits<int>::max()) ||
        normalized_passphrase.size() > static_cast<size_t>(std::numeric_limits<int>::max()) - 8) {
        if (!normalized_mnemonic.empty()) OPENSSL_cleanse(normalized_mnemonic.data(), normalized_mnemonic.size());
        if (!normalized_passphrase.empty()) OPENSSL_cleanse(normalized_passphrase.data(), normalized_passphrase.size());
        return false;
    }
    std::string salt = "mnemonic" + normalized_passphrase;
    const bool ok = PKCS5_PBKDF2_HMAC(
        normalized_mnemonic.data(), static_cast<int>(normalized_mnemonic.size()),
        reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
        2048, EVP_sha512(), 64, out_seed) == 1;
    OPENSSL_cleanse(normalized_mnemonic.data(), normalized_mnemonic.size());
    OPENSSL_cleanse(normalized_passphrase.data(), normalized_passphrase.size());
    OPENSSL_cleanse(salt.data(), salt.size());
    if (!ok) OPENSSL_cleanse(out_seed, 64);
    return ok;
}

bool bip_calculation_from_seed(
    const unsigned char seed[64],
    int purpose,
    char* out_account_prv,
    char* out_account_pub)
{
    if (out_account_prv == nullptr || out_account_pub == nullptr) return false;
    out_account_prv[0] = '\0';
    out_account_pub[0] = '\0';
    if (seed == nullptr || (purpose != 44 && purpose != 49 && purpose != 84)) return false;
    unsigned char m_priv[32] = {0}, m_chain[32] = {0};
    unsigned char p1_priv[32], p1_chain[32];
    unsigned char p2_priv[32], p2_chain[32], p2_pub[33], p2_fingerprint[4];
    unsigned char p3_priv[32], p3_chain[32], p3_pub[33];
    unsigned char bytes[78];

    BIP_Version v = {44, {0x04, 0x88, 0xAD, 0xE4}, {0x04, 0x88, 0xB2, 0x1E}};
    if (purpose == 49) {
        v = {49, {0x04, 0x9D, 0x78, 0x78}, {0x04, 0x9D, 0x7C, 0xB2}};
    } else if (purpose == 84) {
        v = {84, {0x04, 0xB2, 0x43, 0x0C}, {0x04, 0xB2, 0x47, 0x46}};
    }

    bip32_get_master_key(seed, m_priv, m_chain);
    BIGNUM* master = BN_bin2bn(m_priv, 32, nullptr);
    BIGNUM* order = nullptr;
    BN_hex2bn(&order, SECP256K1_N);
    bool ok = master != nullptr && order != nullptr && !BN_is_zero(master) && BN_cmp(master, order) < 0;
    BN_clear_free(master);
    BN_free(order);
    if (ok) ok = bip32_ckd_priv_hardened(m_priv, m_chain, static_cast<unsigned int>(purpose) + 0x80000000U, p1_priv, p1_chain);
    if (ok) ok = bip32_ckd_priv_hardened(p1_priv, p1_chain, 0x80000000U, p2_priv, p2_chain);
    if (ok) {
    ok = get_public_key_and_fingerprint(p2_priv, p2_pub, p2_fingerprint);
    }
    if (ok) {
    ok = bip32_ckd_priv_hardened(p2_priv, p2_chain, 0x80000000U, p3_priv, p3_chain);
    }
    if (ok) {
    ok = get_public_key_and_fingerprint(p3_priv, p3_pub, nullptr);
    }
    if (ok) {

    bytes[4] = 0x03;
    memcpy(&bytes[5], p2_fingerprint, 4);
    bytes[9] = 0x80;
    bytes[10] = 0x00;
    bytes[11] = 0x00;
    bytes[12] = 0x00;
    memcpy(&bytes[13], p3_chain, 32);

    memcpy(bytes, v.prv, 4);
    bytes[45] = 0x00;
    memcpy(&bytes[46], p3_priv, 32);
    base58_encode_check(bytes, 78, out_account_prv);

    memcpy(bytes, v.pub, 4);
    memcpy(&bytes[45], p3_pub, 33);
    base58_encode_check(bytes, 78, out_account_pub);
    } else {
        out_account_prv[0] = '\0';
        out_account_pub[0] = '\0';
    }

    OPENSSL_cleanse(m_priv, sizeof(m_priv));
    OPENSSL_cleanse(m_chain, sizeof(m_chain));
    OPENSSL_cleanse(p1_priv, sizeof(p1_priv));
    OPENSSL_cleanse(p1_chain, sizeof(p1_chain));
    OPENSSL_cleanse(p2_priv, sizeof(p2_priv));
    OPENSSL_cleanse(p2_chain, sizeof(p2_chain));
    OPENSSL_cleanse(p3_priv, sizeof(p3_priv));
    OPENSSL_cleanse(p3_chain, sizeof(p3_chain));
    OPENSSL_cleanse(bytes, sizeof(bytes));
    return ok;
}

bool bip_Calculation(
    const char* mnemonic,
    int purpose,
    char* out_account_prv,
    char* out_account_pub)
{
    if (out_account_prv == nullptr || out_account_pub == nullptr) return false;
    unsigned char seed[64] = {0};
    const bool ok = bitcoin_mnemonic_to_seed(mnemonic, "", seed) &&
        bip_calculation_from_seed(seed, purpose, out_account_prv, out_account_pub);
    OPENSSL_cleanse(seed, sizeof(seed));
    if (!ok) { out_account_prv[0] = '\0'; out_account_pub[0] = '\0'; }
    return ok;
}

bool is_openssl_salted(const unsigned char* data, size_t len)
{
    if (data == nullptr || len < OPENSSL_HEADER_LEN) {
        return false;
    }
    return memcmp(data, OPENSSL_SALTED_MAGIC, sizeof(OPENSSL_SALTED_MAGIC)) == 0;
}

bool aes256_cbc_encrypt_openssl(
    const unsigned char* plaintext,
    size_t plaintext_len,
    const char* password,
    size_t password_len,
    unsigned char* out_data,
    size_t out_capacity,
    size_t* out_len)
{
    if (out_data == nullptr || out_len == nullptr || password == nullptr) {
        return false;
    }
    if ((plaintext_len > 0 && plaintext == nullptr) || plaintext_len > INT_MAX ||
        password_len > INT_MAX || plaintext_len > std::numeric_limits<size_t>::max() - OPENSSL_HEADER_LEN - 16) {
        return false;
    }

    // Worst-case size: 16-byte header + plaintext + up to 16 bytes PKCS#7 padding
    const size_t required_max = OPENSSL_HEADER_LEN + plaintext_len + 16;
    if (out_capacity < required_max) {
        return false;
    }

    unsigned char salt[OPENSSL_SALT_LEN];
    if (RAND_bytes(salt, sizeof(salt)) != 1) {
        return false;
    }

    unsigned char key_iv[48]; // 32-byte key + 16-byte IV
    if (PKCS5_PBKDF2_HMAC(
            password,
            static_cast<int>(password_len),
            salt,
            static_cast<int>(sizeof(salt)),
            OPENSSL_PBKDF2_ITERS,
            EVP_sha256(),
            static_cast<int>(sizeof(key_iv)),
            key_iv) != 1) {
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(key_iv, sizeof(key_iv));
        return false;
    }

    memcpy(out_data, OPENSSL_SALTED_MAGIC, sizeof(OPENSSL_SALTED_MAGIC));
    memcpy(out_data + sizeof(OPENSSL_SALTED_MAGIC), salt, sizeof(salt));

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = false;
    int len1 = 0;
    int len2 = 0;

    if (ctx != nullptr &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key_iv, key_iv + 32) == 1 &&
        (plaintext_len == 0 ||
         EVP_EncryptUpdate(ctx, out_data + OPENSSL_HEADER_LEN, &len1,
                           plaintext, static_cast<int>(plaintext_len)) == 1) &&
        EVP_EncryptFinal_ex(ctx, out_data + OPENSSL_HEADER_LEN + len1, &len2) == 1) {
        *out_len = OPENSSL_HEADER_LEN + static_cast<size_t>(len1 + len2);
        ok = true;
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(key_iv, sizeof(key_iv));
    return ok;
}

bool aes256_cbc_decrypt_openssl(
    const unsigned char* ciphertext,
    size_t ciphertext_len,
    const char* password,
    size_t password_len,
    unsigned char* out_data,
    size_t out_capacity,
    size_t* out_len)
{
    if (!is_openssl_salted(ciphertext, ciphertext_len) ||
        out_data == nullptr || out_len == nullptr || password == nullptr || password_len > INT_MAX) {
        return false;
    }

    const size_t body_len = ciphertext_len - OPENSSL_HEADER_LEN;
    if (body_len == 0 || (body_len % 16) != 0 || body_len > INT_MAX || out_capacity < body_len) {
        return false;
    }

    const unsigned char* salt = ciphertext + sizeof(OPENSSL_SALTED_MAGIC);
    unsigned char key_iv[48];
    if (PKCS5_PBKDF2_HMAC(
            password,
            static_cast<int>(password_len),
            salt,
            static_cast<int>(OPENSSL_SALT_LEN),
            OPENSSL_PBKDF2_ITERS,
            EVP_sha256(),
            static_cast<int>(sizeof(key_iv)),
            key_iv) != 1) {
        OPENSSL_cleanse(key_iv, sizeof(key_iv));
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = false;
    int len1 = 0;
    int len2 = 0;

    if (ctx != nullptr &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key_iv, key_iv + 32) == 1 &&
        EVP_DecryptUpdate(ctx, out_data, &len1,
                          ciphertext + OPENSSL_HEADER_LEN, static_cast<int>(body_len)) == 1 &&
        EVP_DecryptFinal_ex(ctx, out_data + len1, &len2) == 1) {
        *out_len = static_cast<size_t>(len1 + len2);
        ok = true;
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key_iv, sizeof(key_iv));
    return ok;
}
