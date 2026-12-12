#pragma once

#include <filesystem>
#include <string>

void encrypt_folder(const std::filesystem::path& source_dir,
                    const std::filesystem::path& dest_dir,
                    const std::string& password);

void decrypt_folder(const std::filesystem::path& source_dir,
                    const std::filesystem::path& dest_dir,
                    const std::string& password);
