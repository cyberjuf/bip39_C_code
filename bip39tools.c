#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include "bip39_wordlist.h"
const char* BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const char* SECP256K1_N = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
// Convert 32-byte Entropy into 24 Mnemonic Words
void entropy_to_mnemonic(const unsigned char* entropy, char* out_mnemonic)
{
    unsigned char hash[32];
    unsigned int hash_len;

    // 1. Calculate SHA-256 of Entropy[cite: 2]
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(mdctx, entropy, 32);
    EVP_DigestFinal_ex(mdctx, hash, &hash_len);
    EVP_MD_CTX_free(mdctx);

    // 2. First 8 bits of SHA-256 result form the Checksum[cite: 2]
    const unsigned char checksum = hash[0];

    // 3. Combine Entropy (256 bits) + Checksum (8 bits) into buffer[cite: 2]
    unsigned char bits[34] = {0};
    memcpy(bits, entropy, 32);
    bits[32] = checksum;

    // 4. Extract 11-bit chunks to map to word indices (0-2047)[cite: 2]
    int bit_buffer = 0;
    int bit_count = 0;
    int byte_idx = 0;
    int word_count = 0;

    out_mnemonic[0] = '\0';

    while (word_count < 24)
    {
        while (bit_count < 11 && byte_idx < 33)
        {
            bit_buffer = (bit_buffer << 8) | bits[byte_idx];
            bit_count += 8;
            byte_idx++;
        }

        bit_count -= 11;
        const int word_index = (bit_buffer >> bit_count) & 0x7FF; // 11 bits mask[cite: 2]

        strcat(out_mnemonic, bip39_wordlist[word_index]);

        if (word_count < 23)
        {
            strcat(out_mnemonic, " ");
        }

        word_count++;
    }
}

// ฟังก์ชันค้นหาอินเดกซ์ของคำใน Wordlist (0 - 2047)
[[nodiscard]] int find_word_index(const char* word)
{
    for (int i = 0; i < 2048; i++)
    {
        if (strcmp(word, bip39_wordlist[i]) == 0)
        {
            return i;
        }
    }

    return -1; // หาไม่เจอ
}

// Converts a mnemonic back to original raw entropy
// Example: 24 words = 264 bits (256 bits entropy + 8 bits checksum) -> 32 bytes entropy
int mnemonic_to_entropy(
    const char* mnemonic,
    const char**wordlist,
    unsigned char* out_entropy,
    size_t* out_entropy_len)
{
    char m_copy[1024];
    strncpy(m_copy, mnemonic, sizeof(m_copy) - 1);
    m_copy[sizeof(m_copy) - 1] = '\0';

    int word_indices[24];
    int word_count = 0;

    char* token = strtok(m_copy, " ");
    while (token != nullptr && word_count < 24)
    {
        const int idx = find_word_index(token);
        if (idx < 0)
        {
            return -1;
        } // Invalid word

        word_indices[word_count++] = idx;
        token = strtok(nullptr, " ");
    }

    if (token != nullptr || strtok(nullptr, " ") != nullptr)
    {
        return -3; // Too many words
    }

    if (word_count != 12 && word_count != 24)
    {
        return -3;
    } // eccepp on 12 world and 24 world

    // Convert 11-bit word indices into a bit buffer
    unsigned char bit_buffer[64] = {0};
    int total_bits = word_count * 11;

    for (int i = 0; i < word_count; i++)
    {
        for (int b = 0; b < 11; b++)
        {
            if ((word_indices[i] >>(10 - b)) & 1)
            {
                const int bit_idx = i * 11 + b;
                bit_buffer[bit_idx / 8] |=(1 <<(7 -(bit_idx % 8)));
            }
        }
    }

    // Calculate entropy length: total bits minus checksum bits
    // CS = total_bits / 33
    const int checksum_bits = total_bits / 33;
    const int entropy_bits = total_bits - checksum_bits;
    *out_entropy_len = entropy_bits / 8;

    // Extract entropy bytes
    memcpy(out_entropy, bit_buffer, *out_entropy_len);

    // Optional: Verify Checksum with SHA-256
    unsigned char hash[32];
    unsigned int hash_len;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(mdctx, out_entropy, *out_entropy_len);
    EVP_DigestFinal_ex(mdctx, hash, &hash_len);
    EVP_MD_CTX_free(mdctx);

    const unsigned char expected_checksum = hash[0] >>(8 - checksum_bits);
    const unsigned char actual_checksum = bit_buffer[*out_entropy_len] >>(8 - checksum_bits);

    if (expected_checksum != actual_checksum)
    {
        return -2; // Checksum failure
    }

    return 0; // Success
}

// 1. [BIP39] Mnemonic to Seed
void bitcoin_mnemonic_to_seed(
    const char* mnemonic,
    const char* passphrase,
    unsigned char* out_seed)
{
    char salt[256];
    snprintf(salt, sizeof(salt), "mnemonic%s", passphrase != nullptr ? passphrase : "");
    PKCS5_PBKDF2_HMAC(mnemonic, strlen(mnemonic), (unsigned char*) salt, strlen(salt), 2048,
                      EVP_sha512(), 64, out_seed);
}

// 2. [BIP32] Master Key Generation
void bip32_get_master_key(
    const unsigned char* seed,
    unsigned char* out_master_priv,
    unsigned char* out_chain_code)
{
    const char* bip32_key = "Bitcoin seed";
    unsigned int hmac_len;
    unsigned char hmac_result[64];
    HMAC(EVP_sha512(), bip32_key, strlen(bip32_key), seed, 64, hmac_result, &hmac_len);
    memcpy(out_master_priv, hmac_result, 32);
    memcpy(out_chain_code, hmac_result + 32, 32);
}

// ฟังก์ชันคำนวณ Modulo สำหรับสร้างคีย์ลูก
void compute_child_priv_big_number(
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

    BN_add(bn_child, bn_IL, bn_parent);
    BN_mod(bn_child, bn_child, bn_p, ctx);
    BN_bn2binpad(bn_child, out_child_priv, 32);

    BN_free(bn_IL);
    BN_free(bn_parent);
    BN_free(bn_p);
    BN_free(bn_child);
    BN_CTX_free(ctx);
}

void bip32_ckd_priv_hardened(
    const unsigned char* parent_priv,
    const unsigned char* parent_chain,
    unsigned int index,
    unsigned char* out_child_priv,
    unsigned char* out_child_chain)
{
    unsigned char data[1 + 32 + 4];
    unsigned char hmac_result[64];
    unsigned int hmac_len;

    data[0] = 0x00;
    memcpy(data + 1, parent_priv, 32);
    data[33] = (index >> 24) & 0xFF;
    data[34] = (index >> 16) & 0xFF;
    data[35] = (index >> 8) & 0xFF;
    data[36] = index & 0xFF;

    HMAC(EVP_sha512(), parent_chain, 32, data, sizeof(data), hmac_result, &hmac_len);
    memcpy(out_child_chain, hmac_result + 32, 32);
    compute_child_priv_big_number(hmac_result, parent_priv, out_child_priv);
}

// รับค่า Compressed Public Key และลายนิ้วมือ Fingerprint จาก Private Key (รองรับ OpenSSL 3.0+)
void get_public_key_and_fingerprint(
    const unsigned char* priv_key,
    unsigned char* out_pub33,
    unsigned char* out_fingerprint)
{
    BN_CTX* ctx = BN_CTX_new();
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    EC_POINT* pub_point = EC_POINT_new(group);
    BIGNUM* bn_priv = BN_bin2bn(priv_key, 32, nullptr);

    EC_POINT_mul(group, pub_point, bn_priv, nullptr, nullptr, ctx);
    EC_POINT_point2oct(group, pub_point, POINT_CONVERSION_COMPRESSED, out_pub33, 33, ctx);

    // การคำนวณหาลายนิ้วมือ HASH160 (SHA256 ตามด้วย RIPEMD160)
    unsigned char sha256_res[32];
    unsigned char ripemd160_res[20];
    unsigned int sha256_len, ripemd160_len;

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mdctx, out_pub33, 33);
    EVP_DigestFinal_ex(mdctx, sha256_res, &sha256_len);

    const EVP_MD* rmd = EVP_get_digestbyname("RIPEMD160");
    if (rmd == nullptr)
    {
        rmd = EVP_ripemd160();
    } // Fallback แก่เวอร์ชันเก่า

    if (rmd != nullptr)
    {
        EVP_DigestInit_ex(mdctx, rmd, NULL);
        EVP_DigestUpdate(mdctx, sha256_res, 32);
        EVP_DigestFinal_ex(mdctx, ripemd160_res, &ripemd160_len);
    }
    else
    {
        // แผนสำรองหากระบบ OS ดึง RIPEMD160 ไม่ขึ้น ให้คัดลอกค่า SHA256 แทนเพื่อป้องกัน Segfault
        memcpy(ripemd160_res, sha256_res, 20);
    }

    EVP_MD_CTX_free(mdctx);

    if (out_fingerprint != nullptr)
    {
        memcpy(out_fingerprint, ripemd160_res,
               4); // ดึงค่า 4 ไบต์แรกมาทำลายนิ้วมือแม่
    }

    BN_free(bn_priv);
    EC_POINT_free(pub_point);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
}

// 4. [Base58Check] สำหรับคีย์ประเภทสากล (แก้ปัญหา Leading Zero เคลื่อนเรียบร้อย)
void base58_encode_check(const unsigned char* data, int len, char* out_str)
{
    unsigned char hash1[32], hash2[32], extended[128];
    unsigned int hash_len;

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(mdctx, data, len);
    EVP_DigestFinal_ex(mdctx, hash1, &hash_len);
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(mdctx, hash1, 32);
    EVP_DigestFinal_ex(mdctx, hash2, &hash_len);
    EVP_MD_CTX_free(mdctx);

    memcpy(extended, data, len);
    memcpy(extended + len, hash2, 4);
    const int total_len = len + 4;

    unsigned char buf[128] = {0};
    int buf_len = 1;
    for (int i = 0; i < total_len; i++)
    {
        int carry = extended[i];
        for (int j = 0; j < buf_len; j++)
        {
            carry += buf[j] * 256;
            buf[j] = carry % 58;
            carry /= 58;
        }

        while (carry > 0)
        {
            buf[buf_len++] = carry % 58;
            carry /= 58;
        }
    }

    int out_idx = 0;
    // ตรวจนับเฉพาะไบต์ศูนย์หน้าสุดอาร์เรย์ที่แท้จริง
    for (int i = 0; i < total_len && extended[i] == 0; i++)
    {
        out_str[out_idx++] = '1';
    }

    for (int i = buf_len - 1; i >= 0; i--)
    {
        out_str[out_idx++] = BASE58_ALPHABET[buf[i]];
    }

    out_str[out_idx] = '\0';
}

// โครงสร้างสำหรับแมป Magic Version ของคีย์ตาม Purpose
typedef struct
{
    int purpose;
    unsigned char prv[4];
    unsigned char pub[4];
} BIP_Version;

// ฟังก์ชันรวมสำหรับการคำนวณตามมาตรฐาน BIP44 / BIP49 / BIP84 (m/purpose'/0'/0')
void bip_Calculation(
    const char* mnemonic,
    int purpose,
    char* out_account_prv,
    char* out_account_pub)
{
    unsigned char seed[64], m_priv[32], m_chain[32];
    unsigned char p1_priv[32], p1_chain[32];
    unsigned char p2_priv[32], p2_chain[32], p2_pub[33], p2_fingerprint[4];
    unsigned char p3_priv[32], p3_chain[32], p3_pub[33];
    unsigned char bytes[78];

    // ตาราง Magic Version มาตรฐานสากล (Default เป็น BIP44 Legacy)
    BIP_Version v = {44, {0x04, 0x88, 0xAD, 0xE4}, {0x04, 0x88, 0xB2, 0x1E}};
    if (purpose == 49) v = (BIP_Version)
    {
        49, {0x04, 0x9D, 0x78, 0x78}, {0x04, 0x9D, 0x7C, 0xB2}
    }; // yprv / ypub
    else if (purpose == 84) v = (BIP_Version)
    {
        84, {0x04, 0xB2, 0x43, 0x0C}, {0x04, 0xB2, 0x47, 0x46}
    }; // zprv / zpub

    // 1. คำนวณคีย์ตามลำดับชั้น (m/purpose'/0'/0')
    bitcoin_mnemonic_to_seed(mnemonic, "", seed);
    bip32_get_master_key(seed, m_priv, m_chain);

    bip32_ckd_priv_hardened(m_priv, m_chain, purpose + 0x80000000, p1_priv, p1_chain); // m/purpose'
    bip32_ckd_priv_hardened(p1_priv, p1_chain, 0 + 0x80000000, p2_priv, p2_chain);     // m/purpose'/0'
    get_public_key_and_fingerprint(p2_priv, p2_pub, p2_fingerprint);

    bip32_ckd_priv_hardened(p2_priv, p2_chain, 0 + 0x80000000, p3_priv, p3_chain); // m/purpose'/0'/0'
    get_public_key_and_fingerprint(p3_priv, p3_pub, nullptr);

    // โครงสร้างข้อมูลร่วมของ BIP32: Depth(1 Byte) + Parent Fingerprint(4 Bytes) + Child Number(4 Bytes)
    bytes[4] = 0x03;
    memcpy(&bytes[5], p2_fingerprint, 4);
    bytes[9] = 0x80;
    bytes[10] = 0x00;
    bytes[11] = 0x00;
    bytes[12] = 0x00;
    memcpy(&bytes[13], p3_chain, 32);

    // 2. จัดสร้างและ Encode Account Extended Private Key (xprv/yprv/zprv)
    memcpy(bytes, v.prv, 4);
    bytes[45] = 0x00;
    memcpy(&bytes[46], p3_priv, 32);
    base58_encode_check(bytes, 78, out_account_prv);

    // 3. จัดสร้างและ Encode Account Extended Public Key (xpub/ypub/zpub)
    memcpy(bytes, v.pub, 4);
    memcpy(&bytes[45], p3_pub, 33);
    base58_encode_check(bytes, 78, out_account_pub);

    // เคลียร์ข้อมูลสำคัญในหน่วยความจำเพื่อความปลอดภัย
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(m_priv, sizeof(m_priv));
    OPENSSL_cleanse(p1_priv, sizeof(p1_priv));
    OPENSSL_cleanse(p2_priv, sizeof(p2_priv));
    OPENSSL_cleanse(p3_priv, sizeof(p3_priv));
}

int main(int argc, char * argv[])
{
    FILE* file = stdin;
    const char* filename = "stdin";
    char mnemonic_result[1024] = {0};
    unsigned char entropy[32];
    size_t entropy_len = 0;

    // 1. ตรวจสอบและจัดการไฟล์ Input
    if (argc > 1 && (strcmp(argv[1], "-e") == 0 || strcmp(argv[1], "-m") == 0))
    {
        if (argc > 2)
        {
            filename = argv[2];
            if ((file = fopen(filename, "rb")) == nullptr)
            {
                perror("Error opening file");
                return 1;
            }
        }
    }
    else if (argc > 1)
    {
        fprintf(stderr, "Usage: %s [-e filename] or [-m filename/stdin]\n", argv[0]);
        return 1;
    }

    // 2. ประมวลผลตามโหมด (Entropy หรือ Mnemonic)
    if (argc == 1 ||(argc > 1 && strcmp(argv[1], "-e") == 0))
    {
        if (fread(entropy, 1, 32, file) != 32)
        {
            fprintf(stderr, "Error: Expected 32 bytes of entropy\n");
            if (file != stdin)
            {
                fclose(file);
            }

            return 1;
        }

        entropy_to_mnemonic(entropy, mnemonic_result);
    }
    else
    { // โหมด -m (Mnemonic Converter)
        if (!fgets(mnemonic_result, sizeof(mnemonic_result), file))
        {
            if (file != stdin)
            {
                fclose(file);
            }

            return 1;
        }

        mnemonic_result[strcspn(mnemonic_result, "\r\n")] = '\0';

        const int check_status = mnemonic_to_entropy(mnemonic_result, bip39_wordlist, entropy, &entropy_len);
        if (check_status != 0)
        {
            printf("\n[ERROR] Failed to decode mnemonic (%d)\n", check_status);
            if (file != stdin)
            {
                fclose(file);
            }

            return 1;
        }

        printf("\n[SUCCESS] Mnemonic is valid!\n");
    }

    if (file != stdin)
    {
        fclose(file);
    } // ปิดไฟล์เมื่อใช้งานเสร็จสิ้น

    // 3. แสดงผล Entropy และ Mnemonic
    printf("--- [BIP39 Tools Conversion] ---\nSource File: %s\nEntropy (Hex):\n", filename);
    const size_t print_len = (entropy_len > 0) ? entropy_len : 32;
    for (size_t i = 0; i < print_len; i++)
    {
        printf("%02X %s", entropy[i], (i + 1) % 16 == 0 ? "\n" : "");
    }

    printf("Mnemonic Words (24 words):\n%s\n-----------------------------------------------\n",
           mnemonic_result);

    // 4. ลูปเพื่อคำนวณและแสดงผลตามมาตรฐาน BIP44, BIP49, BIP84
    int purposes[] = {44, 49, 84};
    const char * prefixes[][2] = {
        {
            "xprv", "xpub"
        }, {"yprv", "ypub"}, {"zprv", "zpub"}};
    char account_prv[128], account_pub[128];

    for (int i = 0; i < 3; i++)
    {
        bip_Calculation(mnemonic_result, purposes[i], account_prv, account_pub);
        printf("\n--- Account Extended Keys (m/%d'/0'/0') ---\n", purposes[i]);
        printf("Account Extended Private Key (%s):\n%s\n\n", prefixes[i][0], account_prv);
        printf("Account Extended Public Key (%s):\n%s\n", prefixes[i][1], account_pub);
    }

    // ล้างข้อมูลเพื่อความปลอดภัย
    memset(mnemonic_result, 0, sizeof(mnemonic_result));
    memset(account_prv, 0, sizeof(account_prv));
    memset(account_pub, 0, sizeof(account_pub));
    return 0;
}
