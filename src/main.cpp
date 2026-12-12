#include "folder_crypto.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <exception>
#include <iostream>
#include <print>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/crypto.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {

struct StringCleaner {
    std::string& str;
    ~StringCleaner() {
        if (!str.empty()) {
            OPENSSL_cleanse(str.data(), str.size());
        }
    }
};

class TerminalEchoGuard {
public:
    TerminalEchoGuard() {
#ifdef _WIN32
        h_stdin_ = GetStdHandle(STD_INPUT_HANDLE);
        if (GetConsoleMode(h_stdin_, &old_mode_)) {
            SetConsoleMode(h_stdin_, old_mode_ & ~ENABLE_ECHO_INPUT);
            active_ = true;
        }
#else
        if (tcgetattr(STDIN_FILENO, &old_tio_) == 0) {
            termios new_tio = old_tio_;
            new_tio.c_lflag &= ~ECHO;
            if (tcsetattr(STDIN_FILENO, TCSANOW, &new_tio) == 0) {
                active_ = true;
            }
        }
#endif
    }

    ~TerminalEchoGuard() {
        if (!active_) return;
#ifdef _WIN32
        SetConsoleMode(h_stdin_, old_mode_);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &old_tio_);
#endif
    }

    TerminalEchoGuard(const TerminalEchoGuard&) = delete;
    TerminalEchoGuard& operator=(const TerminalEchoGuard&) = delete;

private:
    bool active_ = false;
#ifdef _WIN32
    HANDLE h_stdin_ = INVALID_HANDLE_VALUE;
    DWORD old_mode_ = 0;
#else
    termios old_tio_{};
#endif
};

std::string to_lower(std::string_view sv) {
    std::string result(sv);
    std::ranges::transform(result, result.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return result;
}

std::size_t parse_thread_count(std::string_view val) {
    std::size_t count = 0;
    auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), count);
    if (ec != std::errc{} || ptr != val.data() + val.size() || count == 0) {
        throw std::invalid_argument("Invalid thread count '" + std::string(val) + "'. Must be a positive integer.");
    }
    return count;
}

std::string prompt_password(std::string_view prompt_text) {
    std::print("{}", prompt_text);
    std::fflush(stdout);

    std::string password;
    {
        TerminalEchoGuard guard;
        if (!std::getline(std::cin, password)) {
            std::println("");
            throw std::runtime_error("Failed to read password from input.");
        }
    }
    std::println("");
    return password;
}

enum class Mode {
    None,
    Encrypt,
    Decrypt
};

void print_usage(std::string_view program_name) {
    std::println(stderr, "Usage: {} <mode> [options] <source_folder> [dest_folder]", program_name);
    std::println(stderr, "\nModes:");
    std::println(stderr, "  -e, -E, --encrypt       Encrypt all files in source_folder");
    std::println(stderr, "  -d, -D, --decrypt       Decrypt all .enc files in source_folder");
    std::println(stderr, "  -h, -H, --help          Show this help message");
    std::println(stderr, "\nOptions:");
    std::println(stderr, "  -z, -Z, --compress      Compress files with Zstandard before encrypting");
    std::println(stderr, "                          (automatically skips already-compressed media/archives)");
    std::println(stderr, "  -j, --threads <N>       Cap worker threads to N (default: all CPU cores)");
    std::println(stderr, "\nNotes:");
    std::println(stderr, "  If [dest_folder] is omitted or matches <source_folder>, files are");
    std::println(stderr, "  encrypted/decrypted in-place.");
}

} // namespace

int main(int argc, char* argv[]) {
    Mode mode = Mode::None;
    bool compress = false;
    std::size_t num_threads = 0; // 0 = auto-detect all CPU cores
    std::vector<std::string_view> positional_args;

    try {
        for (int i = 1; i < argc; ++i) {
            std::string_view arg = argv[i];
            std::string arg_lower = to_lower(arg);

            if (arg_lower == "-h" || arg_lower == "--help" || arg_lower == "help") {
                print_usage(argv[0]);
                return 0;
            } else if (arg_lower == "-e" || arg_lower == "--encrypt") {
                if (mode == Mode::Decrypt) {
                    std::println(stderr, "Error: Cannot specify both encrypt and decrypt flags.");
                    return 1;
                }
                mode = Mode::Encrypt;
            } else if (arg_lower == "-d" || arg_lower == "--decrypt") {
                if (mode == Mode::Encrypt) {
                    std::println(stderr, "Error: Cannot specify both encrypt and decrypt flags.");
                    return 1;
                }
                mode = Mode::Decrypt;
            } else if (arg_lower == "-z" || arg_lower == "--compress") {
                compress = true;
            } else if (arg_lower == "-j" || arg_lower == "--threads" || arg_lower == "--jobs") {
                if (i + 1 >= argc) {
                    std::println(stderr, "Error: {} requires a positive integer.", arg);
                    return 1;
                }
                num_threads = parse_thread_count(argv[++i]);
            } else if (arg_lower.starts_with("-j") && arg.size() > 2) {
                num_threads = parse_thread_count(arg.substr(2));
            } else if (arg_lower.starts_with("--threads=")) {
                num_threads = parse_thread_count(arg.substr(10));
            } else if (arg_lower.starts_with("--jobs=")) {
                num_threads = parse_thread_count(arg.substr(7));
            } else {
                positional_args.push_back(arg);
            }
        }
    } catch (const std::exception& e) {
        std::println(stderr, "Error: {}", e.what());
        return 1;
    }

    if (mode == Mode::None) {
        std::println(stderr, "Error: Missing mode flag (-e/--encrypt or -d/--decrypt).\n");
        print_usage(argv[0]);
        return 1;
    }

    if (positional_args.empty() || positional_args.size() > 2) {
        std::println(stderr, "Error: Expected <source_folder> [dest_folder], got {} arguments.\n", positional_args.size());
        print_usage(argv[0]);
        return 1;
    }

    const std::string_view source_dir = positional_args[0];
    const std::string_view dest_dir = (positional_args.size() == 2) ? positional_args[1] : source_dir;

    try {
        std::string password = prompt_password("Enter password: ");
        StringCleaner clean_pwd{password};

        if (password.empty()) {
            std::println(stderr, "Error: Password cannot be empty.");
            return 1;
        }

        if (mode == Mode::Encrypt) {
            std::string confirm = prompt_password("Confirm password: ");
            StringCleaner clean_confirm{confirm};

            if (password != confirm) {
                std::println(stderr, "Error: Passwords do not match.");
                return 1;
            }

            encrypt_folder(source_dir, dest_dir, password, compress, num_threads);
            std::println("Folder encryption completed successfully.");
        } else {
            decrypt_folder(source_dir, dest_dir, password, num_threads);
            std::println("Folder decryption completed successfully.");
        }
    } catch (const std::exception& e) {
        std::println(stderr, "Error: {}", e.what());
        return 1;
    }

    return 0;
}
