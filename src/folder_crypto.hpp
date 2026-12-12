#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

void encrypt_folder(const std::filesystem::path& source_dir,
                    const std::filesystem::path& dest_dir,
                    const std::string& password,
                    bool compress = false,
                    std::size_t max_threads = 0);

void decrypt_folder(const std::filesystem::path& source_dir,
                    const std::filesystem::path& dest_dir,
                    const std::string& password,
                    std::size_t max_threads = 0);
