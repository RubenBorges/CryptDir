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

namespace fs = std::filesystem;

namespace {

constexpr size_t SALT_LEN = 16;
constexpr size_t IV_LEN = 12;
constexpr size_t KEY_LEN = 32; // AES-256
constexpr size_t TAG_LEN = 16; // GCM tag
constexpr size_t HEADER_LEN = SALT_LEN + IV_LEN + TAG_LEN;
constexpr size_t CHUNK_SIZE = 64 * 1024; // 64 KB streaming buffer
constexpr int PBKDF2_ITERS = 600'000;

// RAII buffer that wipes sensitive plaintext/key bytes on destruction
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

void decrypt_file(const fs::path& input_path, const fs::path& output_path, const std::string& password) {
    std::ifstream in(input_path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open encrypted file: " + input_path.string());

    // Read 44-byte header: [SALT (16B)] + [IV (12B)] + [TAG (16B)]
    unsigned char header[HEADER_LEN];
    in.read(reinterpret_cast<char*>(header), HEADER_LEN);
    if (in.gcount() != static_cast<std::streamsize>(HEADER_LEN)) {
        throw std::runtime_error("File is too small or corrupted: " + input_path.string());
    }

    std::span<const unsigned char> header_span(header, HEADER_LEN);
    auto salt = header_span.subspan(0, SALT_LEN);
    auto iv = header_span.subspan(SALT_LEN, IV_LEN);
    auto tag = header_span.subspan(SALT_LEN + IV_LEN, TAG_LEN);

    auto key = derive_key(password, salt);

    fs::create_directories(output_path.parent_path());
    std::ofstream out(output_path, std::ios::binary);
    if (!out) throw std::runtime_error("Cannot open output file: " + output_path.string());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context.");

    std::vector<unsigned char> in_buf(CHUNK_SIZE);
    SecureArray<CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH> out_buf;

    try {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("DecryptInit failed.");

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr) != 1)
            throw std::runtime_error("Set IV length failed.");

        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data.data(), iv.data()) != 1)
            throw std::runtime_error("Key/IV init failed.");

        while (in) {
            in.read(reinterpret_cast<char*>(in_buf.data()), CHUNK_SIZE);
            std::streamsize bytes_read = in.gcount();
            if (bytes_read <= 0) break;

            int out_len = 0;
            if (EVP_DecryptUpdate(ctx, out_buf.data.data(), &out_len, in_buf.data(), static_cast<int>(bytes_read)) != 1)
                throw std::runtime_error("DecryptUpdate failed.");

            if (out_len > 0) {
                out.write(reinterpret_cast<const char*>(out_buf.data.data()), out_len);
            }
        }

        if (in.bad()) {
            throw std::runtime_error("Read error while streaming: " + input_path.string());
        }

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, const_cast<unsigned char*>(tag.data())) != 1)
            throw std::runtime_error("Set GCM tag failed.");

        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, out_buf.data.data(), &final_len) <= 0) {
            throw std::runtime_error("Decryption failed: wrong password or corrupted/tampered file.");
        }

        if (final_len > 0) {
            out.write(reinterpret_cast<const char*>(out_buf.data.data()), final_len);
        }

        out.flush();
        if (!out) {
            throw std::runtime_error("Failed writing decrypted data to: " + output_path.string());
        }
    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        out.close();
        std::error_code ec;
        fs::remove(output_path, ec); // Delete unauthenticated partial file on failure
        throw;
    }

    EVP_CIPHER_CTX_free(ctx);
}

} // namespace

void decrypt_folder(const fs::path& encrypted_dir, const fs::path& restore_dir, const std::string& password) {
    if (!fs::exists(encrypted_dir) || !fs::is_directory(encrypted_dir)) {
        throw std::invalid_argument("Encrypted path is not a valid directory.");
    }

    const bool in_place = fs::weakly_canonical(encrypted_dir) == fs::weakly_canonical(restore_dir);

    std::vector<fs::path> files_to_decrypt;
    for (const auto& entry : fs::recursive_directory_iterator(encrypted_dir)) {
        if (entry.is_regular_file() && entry.path().extension() == ".enc") {
            files_to_decrypt.push_back(entry.path());
        }
    }

    for (const auto& enc_path : files_to_decrypt) {
        fs::path rel_path = fs::relative(enc_path, encrypted_dir);
        fs::path out_path = restore_dir / rel_path;
        out_path.replace_extension("");

        std::println("Decrypting: {} -> {}", rel_path.string(), out_path.string());
        decrypt_file(enc_path, out_path, password);

        if (in_place) {
            fs::remove(enc_path);
        }
    }
}
