#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bip39_core.h"

int main(int argc, char * argv[])
{
    FILE* file = stdin;
    const char* filename = "stdin";
    char mnemonic_result[1024] = {0};
    unsigned char entropy[32];
    size_t entropy_len = 0;

    if (argc > 3 || (argc > 1 && strcmp(argv[1], "-e") != 0 &&
                     strcmp(argv[1], "-m") != 0))
    {
        fprintf(stderr, "Usage: %s [-e [filename]] | -m [filename]\n", argv[0]);
        return 1;
    }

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

    // 2. Process entropy or mnemonic input.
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
        if (fgetc(file) != EOF)
        {
            fprintf(stderr, "Error: Entropy input must be exactly 32 bytes\n");
            if (file != stdin) fclose(file);
            return 1;
        }
        if (ferror(file))
        {
            perror("Error reading entropy");
            if (file != stdin) fclose(file);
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
        // A full buffer without a line ending may have been truncated. Also
        // require EOF after the first line so trailing content is not ignored.
        if (strlen(mnemonic_result) == sizeof(mnemonic_result) - 1 && !feof(file))
        {
            fprintf(stderr, "Error: Mnemonic input is too long\n");
            if (file != stdin) fclose(file);
            return 1;
        }
        int trailing;
        while ((trailing = fgetc(file)) != EOF)
        {
            if (trailing != '\n' && trailing != '\r' && trailing != ' ' && trailing != '\t')
            {
                fprintf(stderr, "Error: Unexpected data after mnemonic\n");
                if (file != stdin) fclose(file);
                return 1;
            }
        }

        const int check_status = mnemonic_to_entropy(mnemonic_result, entropy, &entropy_len);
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

    const int mnemonic_word_count = (entropy_len == 16) ? 12 : 24;
    printf("Mnemonic Words (%d words):\n%s\n-----------------------------------------------\n", mnemonic_word_count,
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
        if (!bip_Calculation(mnemonic_result, purposes[i], account_prv, account_pub))
        {
            fprintf(stderr, "Error: BIP32 key derivation failed for purpose %d\n", purposes[i]);
            memset(mnemonic_result, 0, sizeof(mnemonic_result));
            memset(account_prv, 0, sizeof(account_prv));
            memset(account_pub, 0, sizeof(account_pub));
            return 1;
        }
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
