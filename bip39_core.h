#ifndef BIP39_CORE_H
#define BIP39_CORE_H

#include <cstddef>

void sha256_hash(
    const unsigned char* data,
    size_t len,
    unsigned char out_hash[32]);

bool generate_random_entropy(unsigned char out_entropy[32]);

void entropy_to_mnemonic(
    const unsigned char entropy[32],
    char* out_mnemonic);

int find_word_index(const char* word);

int mnemonic_to_entropy(
    const char* mnemonic,
    unsigned char* out_entropy,
    size_t* out_entropy_len);

bool bitcoin_mnemonic_to_seed(
    const char* mnemonic,
    const char* passphrase,
    unsigned char out_seed[64]);

bool bip_calculation_from_seed(
    const unsigned char seed[64],
    int purpose,
    char* out_account_prv,
    char* out_account_pub);

bool bip_Calculation(
    const char* mnemonic,
    int purpose,
    char* out_account_prv,
    char* out_account_pub);

bool is_openssl_salted(const unsigned char* data, size_t len);

// Encrypts/decrypts using OpenSSL-compatible AES-256-CBC ("Salted__" + 8-byte salt,
// PBKDF2-HMAC-SHA256 with 10,000 iterations), matching:
//   openssl enc -aes-256-cbc -pbkdf2 -salt
bool aes256_cbc_encrypt_openssl(
    const unsigned char* plaintext,
    size_t plaintext_len,
    const char* password,
    size_t password_len,
    unsigned char* out_data,
    size_t out_capacity,
    size_t* out_len);

bool aes256_cbc_decrypt_openssl(
    const unsigned char* ciphertext,
    size_t ciphertext_len,
    const char* password,
    size_t password_len,
    unsigned char* out_data,
    size_t out_capacity,
    size_t* out_len);

#endif // BIP39_CORE_H
