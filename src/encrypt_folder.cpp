#include "folder_crypto.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <zstd.h>

namespace fs = std::filesystem;

namespace {

constexpr size_t SALT_LEN = 16;
constexpr size_t IV_LEN = 12;
constexpr size_t KEY_LEN = 32; // AES-256
constexpr size_t TAG_LEN = 16; // GCM tag
constexpr size_t FLAG_LEN = 1; // 1-byte compression flag
constexpr size_t CHUNK_SIZE = 64 * 1024;
constexpr int PBKDF2_ITERS = 600'000;

constexpr uint8_t FLAG_UNCOMPRESSED = 0x00;
constexpr uint8_t FLAG_ZSTD = 0x01;

template <size_t N> struct SecureArray {
  std::array<unsigned char, N> data{};
  ~SecureArray() { OPENSSL_cleanse(data.data(), data.size()); }
};

bool is_already_compressed(const fs::path &path) {
  static const std::unordered_set<std::string_view> compressed_exts = {
      ".zip",  ".7z",   ".rar",  ".gz",   ".tgz",  ".bz2", ".xz",   ".txz",
      ".zst",  ".tzst", ".lz4",  ".jpg",  ".jpeg", ".png", ".webp", ".gif",
      ".avif", ".heic", ".mp4",  ".mkv",  ".webm", ".avi", ".mov",  ".m4v",
      ".mp3",  ".aac",  ".ogg",  ".opus", ".flac", ".m4a", ".pdf",  ".docx",
      ".xlsx", ".pptx", ".epub", ".apk",  ".jar",  ".dmg", ".iso"};

  std::string ext = path.extension().string();
  std::ranges::transform(ext, ext.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return compressed_exts.contains(ext);
}

SecureArray<KEY_LEN> derive_key(const std::string &password,
                                std::span<const unsigned char> salt) {
  SecureArray<KEY_LEN> key;
  if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                        salt.data(), static_cast<int>(salt.size()),
                        PBKDF2_ITERS, EVP_sha256(), KEY_LEN,
                        key.data.data()) != 1) {
    throw std::runtime_error("Key derivation failed.");
  }
  return key;
}

void encrypt_file(const fs::path &input_path, const fs::path &output_path,
                  const std::string &password, bool use_zstd) {
  std::ifstream in(input_path, std::ios::binary);
  if (!in)
    throw std::runtime_error("Cannot open input file: " + input_path.string());

  unsigned char salt[SALT_LEN];
  unsigned char iv[IV_LEN];
  if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
    throw std::runtime_error("Failed to generate random salt/IV.");
  }

  auto key = derive_key(password, salt);

  std::ofstream out(output_path, std::ios::binary);
  if (!out)
    throw std::runtime_error("Cannot open output file: " +
                             output_path.string());

  const uint8_t comp_flag = use_zstd ? FLAG_ZSTD : FLAG_UNCOMPRESSED;
  unsigned char tag[TAG_LEN]{};

  // Header: [SALT (16B)] + [IV (12B)] + [TAG PLACEHOLDER (16B)] + [COMP_FLAG
  // (1B)]
  out.write(reinterpret_cast<const char *>(salt), SALT_LEN);
  out.write(reinterpret_cast<const char *>(iv), IV_LEN);
  out.write(reinterpret_cast<const char *>(tag), TAG_LEN);
  out.write(reinterpret_cast<const char *>(&comp_flag), FLAG_LEN);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    throw std::runtime_error("Failed to create cipher context.");

  ZSTD_CCtx *cctx = nullptr;
  if (use_zstd) {
    cctx = ZSTD_createCCtx();
    if (!cctx) {
      EVP_CIPHER_CTX_free(ctx);
      throw std::runtime_error("Failed to create Zstd compression context.");
    }
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, ZSTD_CLEVEL_DEFAULT);
  }

  SecureArray<CHUNK_SIZE> in_buf;
  SecureArray<CHUNK_SIZE> comp_buf;
  std::vector<unsigned char> cipher_buf(CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH);

  auto encrypt_and_write = [&](const unsigned char *data, size_t size) {
    if (size == 0)
      return;
    int out_len = 0;
    if (EVP_EncryptUpdate(ctx, cipher_buf.data(), &out_len, data,
                          static_cast<int>(size)) != 1) {
      throw std::runtime_error("EncryptUpdate failed.");
    }
    if (out_len > 0) {
      out.write(reinterpret_cast<const char *>(cipher_buf.data()), out_len);
    }
  };

  try {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
        1)
      throw std::runtime_error("EncryptInit failed.");

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr) != 1)
      throw std::runtime_error("Set IV length failed.");

    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data.data(), iv) != 1)
      throw std::runtime_error("Key/IV init failed.");

    int aad_len = 0;
    if (EVP_EncryptUpdate(ctx, nullptr, &aad_len, &comp_flag, FLAG_LEN) != 1)
      throw std::runtime_error("Failed to authenticate header flag.");

    while (in) {
      in.read(reinterpret_cast<char *>(in_buf.data.data()), CHUNK_SIZE);
      std::streamsize bytes_read = in.gcount();
      if (bytes_read <= 0)
        break;

      if (!use_zstd) {
        encrypt_and_write(in_buf.data.data(), static_cast<size_t>(bytes_read));
      } else {
        ZSTD_inBuffer z_in{in_buf.data.data(), static_cast<size_t>(bytes_read),
                           0};
        while (z_in.pos < z_in.size) {
          ZSTD_outBuffer z_out{comp_buf.data.data(), comp_buf.data.size(), 0};
          size_t ret =
              ZSTD_compressStream2(cctx, &z_out, &z_in, ZSTD_e_continue);
          if (ZSTD_isError(ret)) {
            throw std::runtime_error(std::string("Zstd error: ") +
                                     ZSTD_getErrorName(ret));
          }
          encrypt_and_write(comp_buf.data.data(), z_out.pos);
        }
      }
    }

    if (in.bad()) {
      throw std::runtime_error("Read error while streaming: " +
                               input_path.string());
    }

    if (use_zstd) {
      ZSTD_inBuffer empty_in{nullptr, 0, 0};
      size_t remaining = 0;
      do {
        ZSTD_outBuffer z_out{comp_buf.data.data(), comp_buf.data.size(), 0};
        remaining = ZSTD_compressStream2(cctx, &z_out, &empty_in, ZSTD_e_end);
        if (ZSTD_isError(remaining)) {
          throw std::runtime_error(std::string("Zstd flush error: ") +
                                   ZSTD_getErrorName(remaining));
        }
        encrypt_and_write(comp_buf.data.data(), z_out.pos);
      } while (remaining > 0);
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, cipher_buf.data(), &final_len) != 1)
      throw std::runtime_error("EncryptFinal failed.");

    if (final_len > 0) {
      out.write(reinterpret_cast<const char *>(cipher_buf.data()), final_len);
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1)
      throw std::runtime_error("Get GCM tag failed.");

    out.seekp(SALT_LEN + IV_LEN, std::ios::beg);
    out.write(reinterpret_cast<const char *>(tag), TAG_LEN);
    out.flush();

    if (!out) {
      throw std::runtime_error("Failed writing encrypted data to: " +
                               output_path.string());
    }
  } catch (...) {
    if (cctx)
      ZSTD_freeCCtx(cctx);
    EVP_CIPHER_CTX_free(ctx);
    out.close();
    std::error_code ec;
    fs::remove(output_path, ec);
    throw;
  }

  if (cctx)
    ZSTD_freeCCtx(cctx);
  EVP_CIPHER_CTX_free(ctx);
}

} // namespace
void encrypt_folder(const fs::path& source_dir,
                    const fs::path& dest_dir,
                    const std::string& password,
                    bool compress,
                    std::size_t max_threads) {
    if (!fs::exists(source_dir) || !fs::is_directory(source_dir)) {
        throw std::invalid_argument("Source path is not a valid directory.");
    }

    const bool in_place = fs::weakly_canonical(source_dir) == fs::weakly_canonical(dest_dir);

    struct FileJob {
        fs::path src_path;
        fs::path rel_path;
        fs::path out_path;
    };

    std::vector<FileJob> jobs;
    for (const auto& entry : fs::recursive_directory_iterator(source_dir)) {
        if (entry.is_regular_file()) {
            if (in_place && entry.path().extension() == ".enc") {
                continue;
            }
            fs::path rel_path = fs::relative(entry.path(), source_dir);
            fs::path out_path = dest_dir / rel_path;
            out_path += ".enc";

            fs::create_directories(out_path.parent_path());
            jobs.push_back({entry.path(), std::move(rel_path), std::move(out_path)});
        }
    }

    if (jobs.empty()) {
        std::println("No files found to encrypt.");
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
                    const bool should_compress = compress && !is_already_compressed(job.src_path);

                    {
                        std::lock_guard lock(io_mutex);
                        if (abort_flag.load(std::memory_order_relaxed)) break;
                        std::println("Encrypting{}: {} -> {}",
                                     should_compress ? " [zstd]" : "",
                                     job.rel_path.string(),
                                     job.out_path.string());
                    }

                    try {
                        encrypt_file(job.src_path, job.out_path, password, should_compress);
                        if (in_place) {
                            fs::remove(job.src_path);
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
