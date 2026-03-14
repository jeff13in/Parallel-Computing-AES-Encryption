// aes128_distributed_version.cpp
// AES-128 MPI implementation with encryption and decryption in C++
// Compile: mpic++ -std=c++11 aes128_distributed_version.cpp -o aes128_mpi
// Run: mpirun -np <num_procs> ./aes128_mpi <input> <output> <key>

#include <iostream>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <vector>
#include <string>
#include <mpi.h>

// AES constants, S-box and Rcon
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
void AddRoundKey(uint8_t state[16], const uint8_t roundKey[16])
{
    for (int i = 0; i < 16; ++i)
        state[i] ^= roundKey[i];
}

// SubBytes: apply sbox to each byte
void SubBytes(uint8_t state[16])
{
    for (int i = 0; i < 16; ++i)
        state[i] = sbox[state[i]];
}

// ShiftRows: row-wise shift (state is column-major in AES convention)
void ShiftRows(uint8_t state[16])
{
    
    uint8_t tmp[16];
    // Row 0
    tmp[0] = state[0];
    tmp[4] = state[4];
    tmp[8] = state[8];
    tmp[12] = state[12];
    // Row 1
    tmp[1] = state[5];
    tmp[5] = state[9];
    tmp[9] = state[13];
    tmp[13] = state[1];
    // Row 2
    tmp[2] = state[10];
    tmp[6] = state[14];
    tmp[10] = state[2];
    tmp[14] = state[6];
    // Row 3
    tmp[3] = state[15];
    tmp[7] = state[3];
    tmp[11] = state[7];
    tmp[15] = state[11];
    std::memcpy(state, tmp, 16);
}

// MixColumns: operate on each column separately
void MixColumns(uint8_t state[16])
{
    for (int c = 0; c < 4; ++c)
    {
        int i = 4 * c;
        uint8_t a0 = state[i], a1 = state[i + 1], a2 = state[i + 2], a3 = state[i + 3];
        
        state[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ gmul(a2, 1) ^ gmul(a3, 1);
        state[i + 1] = gmul(a0, 1) ^ gmul(a1, 2) ^ gmul(a2, 3) ^ gmul(a3, 1);
        state[i + 2] = gmul(a0, 1) ^ gmul(a1, 1) ^ gmul(a2, 2) ^ gmul(a3, 3);
        state[i + 3] = gmul(a0, 3) ^ gmul(a1, 1) ^ gmul(a2, 1) ^ gmul(a3, 2);
    }
}

// Encrypt single 16-byte block with AES-128
void AES_EncryptBlock(const uint8_t in[16], const uint8_t roundKeys[176], uint8_t out[16])
{
    // Copy input into state
    uint8_t state[16];
    std::memcpy(state, in, 16);

    // Initial round key
    AddRoundKey(state, roundKeys); // round 0 key (first 16 bytes)

    // 9 main rounds
    for (int round = 1; round <= 9; ++round)
    {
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

// ========== DECRYPTION FUNCTIONS ==========

// InvSubBytes: apply inverse sbox to each byte
void InvSubBytes(uint8_t state[16])
{
    for (int i = 0; i < 16; ++i)
        state[i] = inv_sbox[state[i]];
}

// InvShiftRows: inverse row-wise shift
void InvShiftRows(uint8_t state[16])
{
    uint8_t t[16];
    // Row 0: no shift
    t[0] = state[0];
    t[4] = state[4];
    t[8] = state[8];
    t[12] = state[12];
    // Row 1: shift right by 1
    t[1] = state[13];
    t[5] = state[1];
    t[9] = state[5];
    t[13] = state[9];
    // Row 2: shift right by 2
    t[2] = state[10];
    t[6] = state[14];
    t[10] = state[2];
    t[14] = state[6];
    // Row 3: shift right by 3
    t[3] = state[7];
    t[7] = state[11];
    t[11] = state[15];
    t[15] = state[3];
    std::memcpy(state, t, 16);
}

// InvMixColumns: inverse column mixing
void InvMixColumns(uint8_t state[16])
{
    for (int c = 0; c < 4; ++c)
    {
        int i = 4 * c;
        uint8_t a0 = state[i], a1 = state[i + 1], a2 = state[i + 2], a3 = state[i + 3];
        
        state[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        state[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        state[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        state[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
}

// Decrypt single 16-byte block with AES-128
void AES_DecryptBlock(const uint8_t in[16], const uint8_t roundKeys[176], uint8_t out[16])
{
    // Copy input into state
    uint8_t state[16];
    std::memcpy(state, in, 16);

    // Start with last round key
    AddRoundKey(state, roundKeys + 160); // round 10 key

    // 9 main rounds in reverse
    for (int round = 9; round >= 1; --round)
    {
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
static inline int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    return -1;
}

bool hex_to_bytes16(const std::string &hex, uint8_t out[16])
{
    if (hex.size() != 32)
        return false;
    for (int i = 0; i < 16; ++i)
    {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// Process buffer sequentially for MPI local blocks
void AES_ProcessBuffer_Local(uint8_t *buf, size_t len, const uint8_t roundKeys[176], bool decrypt)
{
    for (size_t offset = 0; offset < len; offset += 16)
    {
        uint8_t tmp[16];
        if (decrypt)
            AES_DecryptBlock(buf + offset, roundKeys, tmp);
        else
            AES_EncryptBlock(buf + offset, roundKeys, tmp);
        std::memcpy(buf + offset, tmp, 16);
    }
}

static void usage(const char *prog)
{
    std::cout << "Usage:\n"
              << "  mpirun -np <num_procs> " << prog << " <input> <output> <32-hex-key>\n"
              << "  mpirun -np <num_procs> " << prog << " --mode enc|dec <input> <output> <32-hex-key>\n"
              << "\nExample:\n"
              << "  mpirun -np 4 " << prog << " input.txt output.enc 0123456789abcdef0123456789abcdef\n";
}

int main(int argc, char *argv[])
{
    // Added Initialize MPI
    MPI_Init(&argc, &argv);

    int rank, size;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank); // Get process rank
    MPI_Comm_size(MPI_COMM_WORLD, &size); // Get total number of processes

    bool decrypt = false;
    int argi = 1;

    // Parse mode option
    if (argc >= 2 && std::string(argv[1]) == "--mode")
    {
        if (argc < 6)
        {
            if (rank == 0)
                usage(argv[0]);
            MPI_Finalize();
            return 1;
        }
        std::string m = argv[2];
        if (m == "enc")
            decrypt = false;
        else if (m == "dec")
            decrypt = true;
        else
        {
            if (rank == 0)
                usage(argv[0]);
            MPI_Finalize();
            return 1;
        }
        argi = 3;
    }

    int nargs = argc - argi;
    if (nargs != 3)
    {
        if (rank == 0)
            usage(argv[0]);
        MPI_Finalize();
        return 1;
    }

    const std::string in_path = argv[argi + 0];
    const std::string out_path = argv[argi + 1];
    const std::string key_hex = argv[argi + 2];

    // Validate key
    if (key_hex.size() != 32)
    {
        if (rank == 0)
            std::cerr << "Error: Key must be exactly 32 hex characters (16 bytes)\n";
        MPI_Finalize();
        return 1;
    }

    // Convert key and broadcast to all processes
    uint8_t key[16];
    if (rank == 0)
    {
        if (!hex_to_bytes16(key_hex, key))
        {
            std::cerr << "Error: Invalid key hex string\n";
            MPI_Abort(MPI_COMM_WORLD, 1);
        }
    }
    MPI_Bcast(key, 16, MPI_UNSIGNED_CHAR, 0, MPI_COMM_WORLD); // Broadcast key to all

    // All processes generate round keys
    uint8_t rk[176];
    KeyExpansion(key, rk);

    std::vector<uint8_t> buffer;
    size_t original_size = 0;
    size_t total_size = 0;

    double start_time, end_time, io_start, io_end, io_time = 0.0;
    double comm_start, comm_end, comm_time = 0.0;
    double compute_time = 0.0;

    //RANK 0, Read file and prepare data
    if (rank == 0)
    {
        io_start = MPI_Wtime();
        std::ifstream infile(in_path, std::ios::binary);
        if (!infile)
        {
            std::cerr << "Error: Could not open input file\n";
            MPI_Abort(MPI_COMM_WORLD, 1);
        }
        buffer.assign((std::istreambuf_iterator<char>(infile)),
                      std::istreambuf_iterator<char>());
        infile.close();
        io_end = MPI_Wtime();
        io_time = io_end - io_start;

        original_size = buffer.size();

        if (!decrypt)
        {
            // Pad to 16-byte multiple
            size_t padded = ((original_size + 15) / 16) * 16;
            buffer.resize(padded, 0);
        }
        else
        {
            if (buffer.size() % 16 != 0)
            {
                std::cerr << "Error: Ciphertext size must be multiple of 16 bytes\n";
                MPI_Abort(MPI_COMM_WORLD, 1);
            }
        }

        total_size = buffer.size();

        std::cout << "Rank 0: File loaded, size = " << total_size << " bytes (I/O time: " << io_time << "s)\n";
        std::cout << "Rank 0: Using " << size << " MPI processes\n";
    }

    // Start parallel computation timing (after I/O)
    MPI_Barrier(MPI_COMM_WORLD); // Synchronize all processes
    start_time = MPI_Wtime();

    //Broadcast the total size to all processes
    comm_start = MPI_Wtime();
    MPI_Bcast(&total_size, 1, MPI_UNSIGNED_LONG, 0, MPI_COMM_WORLD);
    MPI_Bcast(&original_size, 1, MPI_UNSIGNED_LONG, 0, MPI_COMM_WORLD);

    // *** CALCULATE: Blocks per process ***
    size_t total_blocks = total_size / 16;
    size_t blocks_per_proc = total_blocks / size;
    size_t remainder_blocks = total_blocks % size;

    // Handles the uneven distribution and give extra blocks to first few processes
    size_t my_blocks = blocks_per_proc;
    if ((size_t)rank < remainder_blocks)
        my_blocks++;

    size_t my_size = my_blocks * 16;

    // Allocates local buffer for this process
    std::vector<uint8_t> local_buffer(my_size);

    // Scatter distribute blocks to all processes
    // Use Scatterv for uneven distribution
    std::vector<int> sendcounts;
    std::vector<int> displs;

    if (rank == 0)
    {
        sendcounts.resize(size);
        displs.resize(size);
        size_t offset = 0;
        for (int i = 0; i < size; ++i)
        {
            size_t proc_blocks = blocks_per_proc;
            if ((size_t)i < remainder_blocks)
                proc_blocks++;
            sendcounts[i] = proc_blocks * 16;
            displs[i] = offset;
            offset += sendcounts[i];
        }
    }

    MPI_Scatterv(rank == 0 ? buffer.data() : nullptr,
                 rank == 0 ? sendcounts.data() : nullptr,
                 rank == 0 ? displs.data() : nullptr,
                 MPI_UNSIGNED_CHAR,
                 local_buffer.data(),
                 my_size,
                 MPI_UNSIGNED_CHAR,
                 0,
                 MPI_COMM_WORLD);
    comm_end = MPI_Wtime();
    comm_time += (comm_end - comm_start); // Accumulate scatter time

    // Each process encrypts/decrypts its blocks (PURE COMPUTATION)
    double local_start = MPI_Wtime();
    AES_ProcessBuffer_Local(local_buffer.data(), my_size, rk, decrypt);
    double local_end = MPI_Wtime();
    compute_time = local_end - local_start;

    // Print individual process stats
    for (int i = 0; i < size; i++)
    {
        if (rank == i)
        {
            std::cout << "Rank " << rank << ": Processed " << my_blocks
                      << " blocks in " << compute_time << " seconds\n";
        }
        MPI_Barrier(MPI_COMM_WORLD); // Print one at a time
    }

    //  Collect processed blocks back to rank 0
    comm_start = MPI_Wtime();
    MPI_Gatherv(local_buffer.data(),
                my_size,
                MPI_UNSIGNED_CHAR,
                rank == 0 ? buffer.data() : nullptr,
                rank == 0 ? sendcounts.data() : nullptr,
                rank == 0 ? displs.data() : nullptr,
                MPI_UNSIGNED_CHAR,
                0,
                MPI_COMM_WORLD);
    comm_end = MPI_Wtime();
    comm_time += (comm_end - comm_start); // Accumulate gather time

    // End parallel computation timing (before output I/O)
    MPI_Barrier(MPI_COMM_WORLD);
    end_time = MPI_Wtime();
    double parallel_time = end_time - start_time;

    // Find maximum compute time across all processes
    double max_compute_time;
    MPI_Reduce(&compute_time, &max_compute_time, 1, MPI_DOUBLE, MPI_MAX, 0, MPI_COMM_WORLD);

    //  Write output and calculate metrics
    if (rank == 0)
    {
        io_start = MPI_Wtime();
        // Write output file
        std::ofstream outfile(out_path, std::ios::binary);
        if (!outfile)
        {
            std::cerr << "Error: Could not open output file\n";
            MPI_Abort(MPI_COMM_WORLD, 1);
        }
        outfile.write(reinterpret_cast<const char *>(buffer.data()),
                      static_cast<std::streamsize>(total_size));
        outfile.close();
        io_end = MPI_Wtime();
        double output_io_time = io_end - io_start;

        // Calculate metrics
        double throughput_mb_s = (total_size / (1024.0 * 1024.0)) / max_compute_time;
        double time_per_block_us = (max_compute_time * 1000000.0) / total_blocks;

        // Print detailed results
        std::cout << "\n=== Performance Metrics (MPI Distributed) ===\n";
        std::cout << "Number of processes: " << size << "\n";
        std::cout << "Total blocks processed: " << total_blocks << "\n";
        std::cout << "Blocks per process: " << blocks_per_proc << " (+" << remainder_blocks << " remainder)\n";
        std::cout << "File size: " << total_size << " bytes (" << (total_size / (1024.0 * 1024.0)) << " MB)\n\n";

        std::cout << "=== Time Breakdown ===\n";
        std::cout << "Input I/O time:        " << io_time << " s\n";
        std::cout << "Communication time:    " << comm_time << " s\n";
        std::cout << "Pure computation time: " << max_compute_time << " s (max across all processes)\n";
        std::cout << "Output I/O time:       " << output_io_time << " s\n";
        std::cout << "Total parallel time:   " << parallel_time << " s (includes comm + compute)\n";
        std::cout << "Total with I/O:        " << (io_time + parallel_time + output_io_time) << " s\n\n";

        std::cout << "=== Computation Performance ===\n";
        std::cout << "Throughput (computation only): " << throughput_mb_s << " MB/s\n";
        std::cout << "Time per block: " << time_per_block_us << " microseconds\n\n";

        std::cout << "=== Data Distribution ===\n";
        std::cout << "Distribution method: MPI_Scatterv (disjoint blocks)\n";
        std::cout << "Scheduling: Static block distribution\n";
        std::cout << "Load balancing: Remainder blocks distributed to first " << remainder_blocks << " processes\n\n";

        if (!decrypt)
            std::cout << "Encrypted " << original_size << " bytes (padded to "
                      << total_size << " bytes) -> " << out_path << "\n";
        else
            std::cout << "Decrypted " << total_size << " bytes -> " << out_path << "\n";
    }

    // Clean up MPI
    MPI_Finalize();
    return 0;
}
