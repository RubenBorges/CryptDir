#include "folder_crypto.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace fs = std::filesystem;

namespace {

constexpr size_t SALT_LEN = 16;
constexpr size_t IV_LEN = 12;
constexpr size_t KEY_LEN = 32; // AES-256
constexpr size_t TAG_LEN = 16; // GCM tag
constexpr size_t CHUNK_SIZE = 64 * 1024; // 64 KB streaming buffer
constexpr int PBKDF2_ITERS = 600'000;

// RAII buffer that wipes sensitive data using OPENSSL_cleanse on destruction
template <size_t N>
struct SecureArray {
    std::array<unsigned char, N> data{};
    ~SecureArray() { OPENSSL_cleanse(data.data(), data.size()); }
};

SecureArray<KEY_LEN> derive_key(const std::string& password, std::span<const unsigned char> salt) {
    SecureArray<KEY_LEN> key;
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          PBKDF2_ITERS, EVP_sha256(),
                          KEY_LEN, key.data.data()) != 1) {
        throw std::runtime_error("Key derivation failed.");
    }
    return key;
}

void encrypt_file(const fs::path& input_path, const fs::path& output_path, const std::string& password) {
    std::ifstream in(input_path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open input file: " + input_path.string());

    unsigned char salt[SALT_LEN];
    unsigned char iv[IV_LEN];
    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
        throw std::runtime_error("Failed to generate random salt/IV.");
    }

    auto key = derive_key(password, salt);

    fs::create_directories(output_path.parent_path());
    std::ofstream out(output_path, std::ios::binary);
    if (!out) throw std::runtime_error("Cannot open output file: " + output_path.string());

    // Reserve header space: [SALT (16B)] + [IV (12B)] + [TAG PLACEHOLDER (16B)]
    unsigned char tag[TAG_LEN]{};
    out.write(reinterpret_cast<const char*>(salt), SALT_LEN);
    out.write(reinterpret_cast<const char*>(iv), IV_LEN);
    out.write(reinterpret_cast<const char*>(tag), TAG_LEN);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context.");

    SecureArray<CHUNK_SIZE> in_buf;
    std::vector<unsigned char> out_buf(CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH);

    try {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("EncryptInit failed.");

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr) != 1)
            throw std::runtime_error("Set IV length failed.");

        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data.data(), iv) != 1)
            throw std::runtime_error("Key/IV init failed.");

        while (in) {
            in.read(reinterpret_cast<char*>(in_buf.data.data()), CHUNK_SIZE);
            std::streamsize bytes_read = in.gcount();
            if (bytes_read <= 0) break;

            int out_len = 0;
            if (EVP_EncryptUpdate(ctx, out_buf.data(), &out_len, in_buf.data.data(), static_cast<int>(bytes_read)) != 1)
                throw std::runtime_error("EncryptUpdate failed.");

            if (out_len > 0) {
                out.write(reinterpret_cast<const char*>(out_buf.data()), out_len);
            }
        }

        if (in.bad()) {
            throw std::runtime_error("Read error while streaming: " + input_path.string());
        }

        int final_len = 0;
        if (EVP_EncryptFinal_ex(ctx, out_buf.data(), &final_len) != 1)
            throw std::runtime_error("EncryptFinal failed.");

        if (final_len > 0) {
            out.write(reinterpret_cast<const char*>(out_buf.data()), final_len);
        }

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1)
            throw std::runtime_error("Get GCM tag failed.");

        // Seek back to write the finalized GCM authentication tag into the header
        out.seekp(SALT_LEN + IV_LEN, std::ios::beg);
        out.write(reinterpret_cast<const char*>(tag), TAG_LEN);
        out.flush();

        if (!out) {
            throw std::runtime_error("Failed writing encrypted data to: " + output_path.string());
        }
    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        out.close();
        std::error_code ec;
        fs::remove(output_path, ec); // Clean up incomplete output on error
        throw;
    }

    EVP_CIPHER_CTX_free(ctx);
}

} // namespace

void encrypt_folder(const fs::path& source_dir, const fs::path& dest_dir, const std::string& password) {
    if (!fs::exists(source_dir) || !fs::is_directory(source_dir)) {
        throw std::invalid_argument("Source path is not a valid directory.");
    }

    const bool in_place = fs::weakly_canonical(source_dir) == fs::weakly_canonical(dest_dir);

    std::vector<fs::path> files_to_encrypt;
    for (const auto& entry : fs::recursive_directory_iterator(source_dir)) {
        if (entry.is_regular_file()) {
            if (in_place && entry.path().extension() == ".enc") {
                continue;
            }
            files_to_encrypt.push_back(entry.path());
        }
    }

    for (const auto& src_path : files_to_encrypt) {
        fs::path rel_path = fs::relative(src_path, source_dir);
        fs::path out_path = dest_dir / rel_path;
        out_path += ".enc";

        std::println("Encrypting: {} -> {}", rel_path.string(), out_path.string());
        encrypt_file(src_path, out_path, password);

        if (in_place) {
            fs::remove(src_path);
        }
    }
}
