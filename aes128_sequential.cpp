// aes128_sequential.cpp
// AES-128 implementation with encryption and decryption in C++
// Compile: g++ -Wall -std=c++11 aes128_sequential.cpp -o aes128_sequential
// Run: ./aes128_sequential

#include <iostream>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <array>
#include <vector>
#include <string>

// AES constants: S-box and Rcon
static const uint8_t sbox[256] = {
    // 0     1    2    3    4    5    6    7    8    9    A    B    C    D    E    F
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t Rcon[11] = {
    0x00, // Rcon[0] unused
    0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36
};

// Inverse S-box for decryption
static const uint8_t inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

// Helper: print 16 bytes as hex
void print_block_hex(const uint8_t block[16]) {
    for (int i = 0; i < 16; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<int>(block[i]);
        if (i+1 < 16) std::cout << " ";
    }
    std::cout << std::dec << std::endl;
}

// Rotate a word [a0 a1 a2 a3] -> [a1 a2 a3 a0]
void rot_word(uint8_t w[4]) {
    uint8_t tmp = w[0];
    w[0] = w[1];
    w[1] = w[2];
    w[2] = w[3];
    w[3] = tmp;
}

// Apply S-box to 4-byte word
void sub_word(uint8_t w[4]) {
    for (int i = 0; i < 4; ++i) w[i] = sbox[w[i]];
}

// Multiply in GF(2^8) by 2
uint8_t xtime(uint8_t a) {
    return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0x00));
}

// Multiply in GF(2^8) by an arbitrary constant (1,2,3)
uint8_t gmul(uint8_t a, uint8_t b) {
    // Russian peasant multiplication
    uint8_t res = 0;
    uint8_t temp = a;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) res ^= temp;
        bool hi = (temp & 0x80);
        temp <<= 1;
        if (hi) temp ^= 0x1b;
        b >>= 1;
    }
    return res;
}

// Key Expansion for AES-128
// inputKey: 16 bytes, roundKeys: output 176 bytes (11 * 16)
void KeyExpansion(const uint8_t inputKey[16], uint8_t roundKeys[176]) {
    // The first round key is the key itself
    std::memcpy(roundKeys, inputKey, 16);

    uint8_t temp[4];
    int bytesGenerated = 16; // we've generated 16 bytes so far
    int rconIteration = 1;
    uint8_t t;

    while (bytesGenerated < 176) {
        // last 4 bytes
        for (int i = 0; i < 4; ++i)
            temp[i] = roundKeys[bytesGenerated - 4 + i];

        if (bytesGenerated % 16 == 0) {
            // rotate
            rot_word(temp);
            // sub bytes
            sub_word(temp);
            // Rcon
            temp[0] ^= Rcon[rconIteration];
            rconIteration++;
        }

        for (int i = 0; i < 4; ++i) {
            roundKeys[bytesGenerated] = roundKeys[bytesGenerated - 16] ^ temp[i];
            bytesGenerated++;
        }
    }
}

// AddRoundKey: XOR state with round key
void AddRoundKey(uint8_t state[16], const uint8_t roundKey[16]) {
    for (int i = 0; i < 16; ++i) state[i] ^= roundKey[i];
}

// SubBytes: apply sbox to each byte
void SubBytes(uint8_t state[16]) {
    for (int i = 0; i < 16; ++i) state[i] = sbox[state[i]];
}

// ShiftRows: row-wise shift (state is column-major in AES convention)
void ShiftRows(uint8_t state[16]) {
    // AES state as 4x4 matrix (column-major)
    // Row 0: no shift
    // Row 1: shift left by 1
    // Row 2: shift left by 2
    // Row 3: shift left by 3

    uint8_t tmp[16];
    // Row 0
    tmp[0]  = state[0];
    tmp[4]  = state[4];
    tmp[8]  = state[8];
    tmp[12] = state[12];
    // Row 1
    tmp[1]  = state[5];
    tmp[5]  = state[9];
    tmp[9]  = state[13];
    tmp[13] = state[1];
    // Row 2
    tmp[2]  = state[10];
    tmp[6]  = state[14];
    tmp[10] = state[2];
    tmp[14] = state[6];
    // Row 3
    tmp[3]  = state[15];
    tmp[7]  = state[3];
    tmp[11] = state[7];
    tmp[15] = state[11];

    std::memcpy(state, tmp, 16);
}

// MixColumns: operate on each column separately
void MixColumns(uint8_t state[16]) {
    for (int c = 0; c < 4; ++c) {
        int i = 4*c;
        uint8_t a0 = state[i+0];
        uint8_t a1 = state[i+1];
        uint8_t a2 = state[i+2];
        uint8_t a3 = state[i+3];

        // Column multiplication by fixed matrix:
        // [2 3 1 1]
        // [1 2 3 1]
        // [1 1 2 3]
        // [3 1 1 2]
        uint8_t r0 = gmul(a0, 2) ^ gmul(a1, 3) ^ gmul(a2, 1) ^ gmul(a3, 1);
        uint8_t r1 = gmul(a0, 1) ^ gmul(a1, 2) ^ gmul(a2, 3) ^ gmul(a3, 1);
        uint8_t r2 = gmul(a0, 1) ^ gmul(a1, 1) ^ gmul(a2, 2) ^ gmul(a3, 3);
        uint8_t r3 = gmul(a0, 3) ^ gmul(a1, 1) ^ gmul(a2, 1) ^ gmul(a3, 2);

        state[i+0] = r0;
        state[i+1] = r1;
        state[i+2] = r2;
        state[i+3] = r3;
    }
}

// ========== DECRYPTION FUNCTIONS ==========

// InvSubBytes: apply inverse sbox to each byte
void InvSubBytes(uint8_t state[16]) {
    for (int i = 0; i < 16; ++i) state[i] = inv_sbox[state[i]];
}

// InvShiftRows: inverse row-wise shift
void InvShiftRows(uint8_t state[16]) {
    uint8_t tmp[16];
    // Row 0: no shift
    tmp[0]  = state[0];
    tmp[4]  = state[4];
    tmp[8]  = state[8];
    tmp[12] = state[12];
    // Row 1: shift right by 1
    tmp[1]  = state[13];
    tmp[5]  = state[1];
    tmp[9]  = state[5];
    tmp[13] = state[9];
    // Row 2: shift right by 2
    tmp[2]  = state[10];
    tmp[6]  = state[14];
    tmp[10] = state[2];
    tmp[14] = state[6];
    // Row 3: shift right by 3
    tmp[3]  = state[7];
    tmp[7]  = state[11];
    tmp[11] = state[15];
    tmp[15] = state[3];

    std::memcpy(state, tmp, 16);
}

// InvMixColumns: inverse column mixing
void InvMixColumns(uint8_t state[16]) {
    for (int c = 0; c < 4; ++c) {
        int i = 4*c;
        uint8_t a0 = state[i+0];
        uint8_t a1 = state[i+1];
        uint8_t a2 = state[i+2];
        uint8_t a3 = state[i+3];

        // Inverse matrix multiplication:
        // [14 11 13  9]
        // [ 9 14 11 13]
        // [13  9 14 11]
        // [11 13  9 14]
        uint8_t r0 = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
        uint8_t r1 = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
        uint8_t r2 = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
        uint8_t r3 = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);

        state[i+0] = r0;
        state[i+1] = r1;
        state[i+2] = r2;
        state[i+3] = r3;
    }
}

// Encrypt single 16-byte block with AES-128
void AES_EncryptBlock(uint8_t in[16], const uint8_t roundKeys[176], uint8_t out[16]) {
    // Copy input into state
    uint8_t state[16];
    std::memcpy(state, in, 16);

    // Initial round key
    AddRoundKey(state, roundKeys); // round 0 key (first 16 bytes)

    // 9 main rounds
    for (int round = 1; round <= 9; ++round) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, roundKeys + round * 16);
    }

    // Final round (no MixColumns)
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, roundKeys + 160); // round 10 key

    // Output
    std::memcpy(out, state, 16);
}

// Decrypt single 16-byte block with AES-128
void AES_DecryptBlock(uint8_t in[16], const uint8_t roundKeys[176], uint8_t out[16]) {
    // Copy input into state
    uint8_t state[16];
    std::memcpy(state, in, 16);

    // Start with last round key
    AddRoundKey(state, roundKeys + 160); // round 10 key

    // 9 main rounds in reverse
    for (int round = 9; round >= 1; --round) {
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, roundKeys + round * 16);
        InvMixColumns(state);
    }

    // Final round (no InvMixColumns)
    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(state, roundKeys); // round 0 key

    // Output
    std::memcpy(out, state, 16);
}

// Small helper to parse hex string into 16-byte array (expects exactly 32 hex chars)
bool hex_to_bytes16(const std::string &hex, uint8_t out[16]) {
    if (hex.size() != 32) return false;
    for (int i = 0; i < 16; ++i) {
        std::string byteHex = hex.substr(i*2, 2);
        unsigned int val;
        if (std::sscanf(byteHex.c_str(), "%x", &val) != 1) return false;
        out[i] = static_cast<uint8_t>(val);
    }
    return true;
}

// Parse hex string of any length into byte vector
bool hex_to_bytes(const std::string &hex, std::vector<uint8_t> &out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    for (size_t i = 0; i < hex.size(); i += 2) {
        std::string byteHex = hex.substr(i, 2);
        unsigned int val;
        if (std::sscanf(byteHex.c_str(), "%x", &val) != 1) return false;
        out.push_back(static_cast<uint8_t>(val));
    }
    return true;
}

// Encrypt a sentence using AES-128 with PKCS#7 padding
std::vector<uint8_t> encrypt_sentence(const std::string &sentence, const uint8_t key[16]) {
    // Pad the sentence to multiple of 16 bytes (PKCS#7 padding)
    size_t len = sentence.size();
    size_t padded_len = ((len / 16) + 1) * 16;
    uint8_t pad_value = padded_len - len;

    std::vector<uint8_t> padded_data(padded_len, pad_value);
    std::memcpy(padded_data.data(), sentence.c_str(), len);

    // Generate round keys
    uint8_t roundKeys[176];
    KeyExpansion(key, roundKeys);

    std::vector<uint8_t> ciphertext;
    ciphertext.reserve(padded_len);

    // Encrypt each 16-byte block
    for (size_t i = 0; i < padded_len; i += 16) {
        uint8_t block[16];
        uint8_t encrypted[16];
        std::memcpy(block, &padded_data[i], 16);
        AES_EncryptBlock(block, roundKeys, encrypted);

        for (int j = 0; j < 16; j++) {
            ciphertext.push_back(encrypted[j]);
        }
    }

    return ciphertext;
}

// Decrypt ciphertext back to plaintext with PKCS#7 padding removal
std::string decrypt_sentence(const std::vector<uint8_t> &ciphertext, const uint8_t key[16]) {
    if (ciphertext.size() % 16 != 0) {
        std::cerr << "Error: Ciphertext length must be multiple of 16\n";
        return "";
    }

    // Generate round keys
    uint8_t roundKeys[176];
    KeyExpansion(key, roundKeys);

    std::vector<uint8_t> plaintext;
    plaintext.reserve(ciphertext.size());

    // Decrypt each 16-byte block
    for (size_t i = 0; i < ciphertext.size(); i += 16) {
        uint8_t block[16];
        uint8_t decrypted[16];
        std::memcpy(block, &ciphertext[i], 16);
        AES_DecryptBlock(block, roundKeys, decrypted);

        for (int j = 0; j < 16; j++) {
            plaintext.push_back(decrypted[j]);
        }
    }

    // Remove PKCS#7 padding
    if (!plaintext.empty()) {
        uint8_t pad_value = plaintext.back();
        if (pad_value > 0 && pad_value <= 16) {
            // Verify padding is valid
            bool valid_padding = true;
            for (size_t i = plaintext.size() - pad_value; i < plaintext.size(); ++i) {
                if (plaintext[i] != pad_value) {
                    valid_padding = false;
                    break;
                }
            }
            if (valid_padding) {
                plaintext.resize(plaintext.size() - pad_value);
            }
        }
    }

    return std::string(plaintext.begin(), plaintext.end());
}

int main(int argc, char* argv[]) {
    // Run test vector first to verify correctness
    std::cout << "=== AES-128 Test Vector Verification ===\n";
    const std::string pt_hex = "00112233445566778899aabbccddeeff";
    const std::string key_hex = "000102030405060708090a0b0c0d0e0f";
    uint8_t plaintext[16], key[16];
    if (!hex_to_bytes16(pt_hex, plaintext) || !hex_to_bytes16(key_hex, key)) {
        std::cerr << "Invalid test vectors." << std::endl;
        return 1;
    }

    uint8_t roundKeys[176];
    KeyExpansion(key, roundKeys);

    uint8_t ciphertext[16];
    AES_EncryptBlock(plaintext, roundKeys, ciphertext);

    std::cout << "Plaintext:  ";
    print_block_hex(plaintext);
    std::cout << "Key:        ";
    print_block_hex(key);
    std::cout << "Ciphertext: ";
    print_block_hex(ciphertext);

    const uint8_t expected[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    bool ok = std::memcmp(ciphertext, expected, 16) == 0;
    std::cout << "Expected:   69 c4 e0 d8 6a 7b 04 30 d8 cd b7 80 70 b4 c5 5a\n";
    std::cout << "Encryption test: " << (ok ? "PASSED" : "FAILED") << "\n";

    // Test decryption
    uint8_t decrypted[16];
    AES_DecryptBlock(ciphertext, roundKeys, decrypted);
    bool decrypt_ok = std::memcmp(decrypted, plaintext, 16) == 0;
    std::cout << "Decryption test: " << (decrypt_ok ? "PASSED" : "FAILED") << "\n";

    // Interactive mode for sentences
    std::cout << "\n=== Sentence Encryption/Decryption ===\n";
    std::cout << "Choose mode:\n";
    std::cout << "1. Encrypt a sentence\n";
    std::cout << "2. Decrypt ciphertext (hex)\n";
    std::cout << "Enter choice (1 or 2): ";

    int choice;
    std::cin >> choice;
    std::cin.ignore(); // Clear newline

    uint8_t sentence_key[16];
    std::cout << "Enter 128-bit key (32 hex chars) or press Enter for default: ";
    std::string key_input;
    std::getline(std::cin, key_input);

    if (key_input.empty()) {
        const std::string default_key = "000102030405060708090a0b0c0d0e0f";
        hex_to_bytes16(default_key, sentence_key);
        std::cout << "Using default key: " << default_key << "\n";
    } else {
        if (!hex_to_bytes16(key_input, sentence_key)) {
            std::cerr << "Invalid key format. Using default key.\n";
            const std::string default_key = "000102030405060708090a0b0c0d0e0f";
            hex_to_bytes16(default_key, sentence_key);
        }
    }

    if (choice == 1) {
        // Encryption mode
        std::cout << "\nEnter sentence to encrypt: ";
        std::string sentence;
        std::getline(std::cin, sentence);

        std::vector<uint8_t> encrypted = encrypt_sentence(sentence, sentence_key);

        std::cout << "\n--- Encryption Result ---\n";
        std::cout << "Original: " << sentence << "\n";
        std::cout << "Length: " << sentence.size() << " bytes\n";
        std::cout << "\nCiphertext (hex):\n";
        for (size_t i = 0; i < encrypted.size(); ++i) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                     << static_cast<int>(encrypted[i]);
            if ((i + 1) % 16 == 0) std::cout << "\n";
            else if (i + 1 < encrypted.size()) std::cout << " ";
        }
        std::cout << std::dec << "\n";

        // Show as single line for easy copying
        std::cout << "\nCiphertext (single line): ";
        for (size_t i = 0; i < encrypted.size(); ++i) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                     << static_cast<int>(encrypted[i]);
        }
        std::cout << std::dec << "\n";

    } else if (choice == 2) {
        // Decryption mode
        std::cout << "\nEnter ciphertext (hex, no spaces): ";
        std::string cipher_hex;
        std::getline(std::cin, cipher_hex);

        // Remove spaces if any
        cipher_hex.erase(std::remove(cipher_hex.begin(), cipher_hex.end(), ' '), cipher_hex.end());

        std::vector<uint8_t> cipher_bytes;
        if (!hex_to_bytes(cipher_hex, cipher_bytes)) {
            std::cerr << "Invalid hex format.\n";
            return 1;
        }

        std::string decrypted_text = decrypt_sentence(cipher_bytes, sentence_key);

        std::cout << "\n--- Decryption Result ---\n";
        std::cout << "Decrypted text: " << decrypted_text << "\n";
    } else {
        std::cerr << "Invalid choice.\n";
        return 1;
    }

    return 0;
}