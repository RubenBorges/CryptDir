#include "folder_crypto.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <zstd.h>

namespace fs = std::filesystem;

namespace {

constexpr size_t SALT_LEN = 16;
constexpr size_t IV_LEN = 12;
constexpr size_t KEY_LEN = 32; // AES-256
constexpr size_t TAG_LEN = 16; // GCM tag
constexpr size_t FLAG_LEN = 1; // 1-byte compression flag
constexpr size_t HEADER_LEN = SALT_LEN + IV_LEN + TAG_LEN + FLAG_LEN;
constexpr size_t CHUNK_SIZE = 64 * 1024;
constexpr int PBKDF2_ITERS = 600'000;

constexpr uint8_t FLAG_UNCOMPRESSED = 0x00;
constexpr uint8_t FLAG_ZSTD = 0x01;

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

    // Read 45-byte header: [SALT (16B)] + [IV (12B)] + [TAG (16B)] + [COMP_FLAG (1B)]
    unsigned char header[HEADER_LEN];
    in.read(reinterpret_cast<char*>(header), HEADER_LEN);
    if (in.gcount() != static_cast<std::streamsize>(HEADER_LEN)) {
        throw std::runtime_error("File is too small or corrupted: " + input_path.string());
    }

    std::span<const unsigned char> header_span(header, HEADER_LEN);
    auto salt = header_span.subspan(0, SALT_LEN);
    auto iv = header_span.subspan(SALT_LEN, IV_LEN);
    auto tag = header_span.subspan(SALT_LEN + IV_LEN, TAG_LEN);
    const uint8_t comp_flag = header[SALT_LEN + IV_LEN + TAG_LEN];

    if (comp_flag != FLAG_UNCOMPRESSED && comp_flag != FLAG_ZSTD) {
        throw std::runtime_error("Unsupported compression flag in file header: " + input_path.string());
    }
    const bool is_zstd = (comp_flag == FLAG_ZSTD);

    auto key = derive_key(password, salt);

    std::ofstream out(output_path, std::ios::binary);
    if (!out) throw std::runtime_error("Cannot open output file: " + output_path.string());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context.");

    ZSTD_DCtx* dctx = nullptr;
    if (is_zstd) {
        dctx = ZSTD_createDCtx();
        if (!dctx) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to create Zstd decompression context.");
        }
    }

    std::vector<unsigned char> cipher_buf(CHUNK_SIZE);
    SecureArray<CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH> dec_buf;
    SecureArray<CHUNK_SIZE> plain_buf;

    auto write_decrypted_chunk = [&](const unsigned char* data, size_t size) {
        if (size == 0) return;
        if (!is_zstd) {
            out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
            return;
        }
        ZSTD_inBuffer z_in{data, size, 0};
        while (z_in.pos < z_in.size) {
            ZSTD_outBuffer z_out{plain_buf.data.data(), plain_buf.data.size(), 0};
            size_t ret = ZSTD_decompressStream(dctx, &z_out, &z_in);
            if (ZSTD_isError(ret)) {
                throw std::runtime_error(std::string("Zstd decompression error: ") + ZSTD_getErrorName(ret));
            }
            if (z_out.pos > 0) {
                out.write(reinterpret_cast<const char*>(plain_buf.data.data()), static_cast<std::streamsize>(z_out.pos));
            }
        }
    };

    try {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("DecryptInit failed.");

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr) != 1)
            throw std::runtime_error("Set IV length failed.");

        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data.data(), iv.data()) != 1)
            throw std::runtime_error("Key/IV init failed.");

        int aad_len = 0;
        if (EVP_DecryptUpdate(ctx, nullptr, &aad_len, &comp_flag, FLAG_LEN) != 1)
            throw std::runtime_error("Failed to verify header flag.");

        while (in) {
            in.read(reinterpret_cast<char*>(cipher_buf.data()), CHUNK_SIZE);
            std::streamsize bytes_read = in.gcount();
            if (bytes_read <= 0) break;

            int out_len = 0;
            if (EVP_DecryptUpdate(ctx, dec_buf.data.data(), &out_len, cipher_buf.data(), static_cast<int>(bytes_read)) != 1)
                throw std::runtime_error("DecryptUpdate failed.");

            write_decrypted_chunk(dec_buf.data.data(), static_cast<size_t>(out_len));
        }

        if (in.bad()) {
            throw std::runtime_error("Read error while streaming: " + input_path.string());
        }

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, const_cast<unsigned char*>(tag.data())) != 1)
            throw std::runtime_error("Set GCM tag failed.");

        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, dec_buf.data.data(), &final_len) <= 0) {
            throw std::runtime_error("Decryption failed: wrong password or corrupted/tampered file.");
        }

        write_decrypted_chunk(dec_buf.data.data(), static_cast<size_t>(final_len));

        out.flush();
        if (!out) {
            throw std::runtime_error("Failed writing decrypted data to: " + output_path.string());
        }
    } catch (...) {
        if (dctx) ZSTD_freeDCtx(dctx);
        EVP_CIPHER_CTX_free(ctx);
        out.close();
        std::error_code ec;
        fs::remove(output_path, ec);
        throw;
    }

    if (dctx) ZSTD_freeDCtx(dctx);
    EVP_CIPHER_CTX_free(ctx);
}

} // namespace
void decrypt_folder(const fs::path& encrypted_dir,
                    const fs::path& restore_dir,
                    const std::string& password,
                    std::size_t max_threads) {
    if (!fs::exists(encrypted_dir) || !fs::is_directory(encrypted_dir)) {
        throw std::invalid_argument("Encrypted path is not a valid directory.");
    }

    const bool in_place = fs::weakly_canonical(encrypted_dir) == fs::weakly_canonical(restore_dir);

    struct FileJob {
        fs::path enc_path;
        fs::path rel_path;
        fs::path out_path;
    };

    std::vector<FileJob> jobs;
    for (const auto& entry : fs::recursive_directory_iterator(encrypted_dir)) {
        if (entry.is_regular_file() && entry.path().extension() == ".enc") {
            fs::path rel_path = fs::relative(entry.path(), encrypted_dir);
            fs::path out_path = restore_dir / rel_path;
            out_path.replace_extension("");

            fs::create_directories(out_path.parent_path());
            jobs.push_back({entry.path(), std::move(rel_path), std::move(out_path)});
        }
    }

    if (jobs.empty()) {
        std::println("No .enc files found to decrypt.");
        return;
    }

    const std::size_t hw_threads = std::max<std::size_t>(1, std::jthread::hardware_concurrency());
    const std::size_t requested_threads = (max_threads > 0) ? max_threads : hw_threads;
    const std::size_t num_workers = std::min(jobs.size(), requested_threads);

    std::atomic<std::size_t> next_idx{0};
    std::atomic<bool> abort_flag{false};
    std::mutex io_mutex;
    std::exception_ptr first_error = nullptr;

    {
        std::vector<std::jthread> workers;
        workers.reserve(num_workers);

        for (std::size_t w = 0; w < num_workers; ++w) {
            workers.emplace_back([&]() {
                while (!abort_flag.load(std::memory_order_relaxed)) {
                    std::size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= jobs.size()) break;

                    const auto& job = jobs[idx];

                    {
                        std::lock_guard lock(io_mutex);
                        if (abort_flag.load(std::memory_order_relaxed)) break;
                        std::println("Decrypting: {} -> {}", job.rel_path.string(), job.out_path.string());
                    }

                    try {
                        decrypt_file(job.enc_path, job.out_path, password);
                        if (in_place) {
                            fs::remove(job.enc_path);
                        }
                    } catch (...) {
                        std::lock_guard lock(io_mutex);
                        if (!first_error) {
                            first_error = std::current_exception();
                        }
                        abort_flag.store(true, std::memory_order_relaxed);
                        break;
                    }
                }
            });
        }
    }

    if (first_error) {
        std::rethrow_exception(first_error);
    }
}
