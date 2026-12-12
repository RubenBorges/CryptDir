# CryptDir

A fast, multi-threaded C++26 command-line utility for recursively encrypting and decrypting entire directories using **AES-256-GCM** authenticated encryption, **PBKDF2-HMAC-SHA256** key derivation, and optional **Zstandard (`libzstd`)** streaming compression.

## Features

- **Authenticated Encryption (AES-256-GCM):** Guarantees confidentiality and tamper detection. Modified files or incorrect passwords fail authentication before unverified plaintext is kept.
- **Strong Key Derivation:** Uses PBKDF2-HMAC-SHA256 (600,000 iterations) with a unique 16-byte random salt and 12-byte IV per file.
- **Optional Zstandard Compression (`-z` / `--compress`):** Compresses files on-the-fly before encryption while automatically skipping already-compressed formats (`.zip`, `.7z`, `.jpg`, `.mp4`, `.mkv`, `.pdf`, `.flac`, etc.).
- **Multi-Core Parallel Processing (`-j` / `--threads`):** Uses a `std::jthread` worker pool to encrypt and decrypt files concurrently across all available CPU cores, or caps thread count manually for background jobs.
- **Chunked Streaming I/O:** Processes files in 64 KB chunks to maintain a minimal memory footprint (~192 KB per active worker) even on multi-gigabyte archives and videos.
- **Secure Memory Cleansing:** Wipes passwords, derived keys, and plaintext buffers from RAM immediately after use via `OPENSSL_cleanse`.
- **Hidden Terminal Password Prompting:** Disables terminal echo (`termios` / Win32 Console API) so passwords never appear in shell history or `ps` output, with double-entry confirmation during encryption.
- **In-Place or Out-of-Place Modes:** Encrypt or decrypt into a separate destination folder, or omit the destination to safely replace files in-place.

## Project Structure

```text
cryptdir/
├── CMakeLists.txt          # Root CMake configuration (C++26 + OpenSSL + libzstd)
├── .clangd                 # clangd LSP configuration
├── .gitignore              # Git ignore rules
├── autobuild.sh            # Automated CMake configure & build script
├── install.sh              # User/system installation & uninstallation script
├── clean.sh                # Build and cache cleanup script
├── LICENSE                 # MIT License
├── README.md               # Project documentation
└── src/
    ├── CMakeLists.txt      # Target executable rules
    ├── folder_crypto.hpp   # Public encryption/decryption declarations
    ├── main.cpp            # CLI argument parsing and hidden password prompt
    ├── encrypt_folder.cpp  # Parallel AES-256-GCM + Zstd folder encryption
    └── decrypt_folder.cpp  # Parallel AES-256-GCM + Zstd folder decryption
```

## Prerequisites

Ensure the following tools and libraries are installed on your system:

- **C++26-capable compiler:** GCC 14+ or Clang 18+ (with `<print>`, `<thread>`, and `std::span` support)
- **CMake:** 3.28 or newer
- **Build tool:** Ninja (recommended) or GNU Make
- **pkg-config / pkgconf:** Used by CMake to locate `libzstd`
- **OpenSSL:** Development headers and libraries
- **Zstandard (`libzstd`):** Development headers and libraries

### Installing Dependencies

- **Arch Linux:**
  ```bash
  sudo pacman -S base-devel cmake ninja pkgconf openssl zstd
  ```
- **Debian / Ubuntu:**
  ```bash
  sudo apt update && sudo apt install build-essential cmake ninja-build pkg-config libssl-dev libzstd-dev
  ```
- **Fedora:**
  ```bash
  sudo dnf install gcc-c++ cmake ninja-build pkgconf-pkg-config openssl-devel libzstd-devel
  ```
- **macOS (Homebrew):**
  ```bash
  brew install cmake ninja pkgconf openssl@3 zstd
  ```

## Building from Source

First, clone the repository and make the helper scripts executable:

```bash
git clone <your-repo-url> cryptdir
cd cryptdir
chmod +x autobuild.sh install.sh clean.sh
```

### Option 1: Automated Build (Recommended)

Run `autobuild.sh` to configure CMake, compile the binary in `Release` mode, and link `compile_commands.json` for `clangd`:

```bash
./autobuild.sh
```

The compiled executable will be placed at `./build/src/cryptdir`.

*(Optional)* To build with debug symbols:
```bash
./autobuild.sh Debug
```

### Option 2: Manual CMake Build

If you prefer invoking CMake directly:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

## Installation

Use `install.sh` to install `cryptdir` into your `PATH` (it will automatically build the `Release` binary first if not already compiled):

```bash
# Install for the current user (~/.local/bin/cryptdir) — no sudo required
./install.sh

# Install system-wide (/usr/local/bin/cryptdir) — prompts for sudo if needed
./install.sh --system

# Install directly into a specific binary directory (e.g., ~/HomeBin/cryptdir)
./install.sh --dir ~/HomeBin
./install.sh -d ~/HomeBin

# Install using a standard Unix prefix (<prefix>/bin/cryptdir)
./install.sh --prefix /opt/cryptdir

# Force a fresh Release rebuild before installing
./install.sh --rebuild
```

Run `./install.sh --help` to view all installation flags.

### Uninstalling

```bash
# Remove from default (~/.local/bin/cryptdir)
./install.sh --uninstall

# Remove from system-wide (/usr/local/bin/cryptdir)
./install.sh --system --uninstall

# Remove from a custom directory
./install.sh --uninstall --dir ~/HomeBin
```

## Cleaning Build Artifacts

To remove the `build/` directory, `.cache/`, and `compile_commands.json`:

```bash
./clean.sh
```

## Usage

```text
cryptdir <mode> [options] <source_folder> [dest_folder]
```
*(If not installed globally, run `./build/src/cryptdir` instead.)*

### Modes

| Flag | Description |
| :--- | :--- |
| `-e`, `-E`, `--encrypt` | Encrypt all regular files in `<source_folder>` into `.enc` files |
| `-d`, `-D`, `--decrypt` | Decrypt all `.enc` files in `<source_folder>` and restore originals |
| `-h`, `-H`, `--help` | Display usage help |

### Options

| Flag | Description |
| :--- | :--- |
| `-z`, `-Z`, `--compress` | Compress files with Zstandard before encrypting (automatically skips already-compressed extensions) |
| `-j <N>`, `--threads <N>`, `--jobs <N>` | Cap worker threads to `N` (also supports `-j<N>`, `--threads=<N>`, and `--jobs=<N>`; defaults to all CPU cores) |

### Examples

**Encrypt to a separate backup folder with Zstandard compression:**
```bash
cryptdir -e -z ./my_docs ./encrypted_backup
```

**Decrypt from a backup folder (automatically detects compressed vs. uncompressed files):**
```bash
cryptdir -d ./encrypted_backup ./restored_docs
```

**Encrypt in-place using at most 2 worker threads:**
```bash
cryptdir -e -z -j 2 ./my_docs
```

**Decrypt in-place with a thread cap:**
```bash
cryptdir -d --threads=2 ./my_docs
```

## File Format Layout

Each `.enc` file stores its cryptographic and compression metadata in a **45-byte header** followed by the ciphertext:

```text
[ 16-byte Salt ] [ 12-byte IV ] [ 16-byte GCM Auth Tag ] [ 1-byte Flags ] [ Variable-Length Ciphertext ]
```

- **Flags (`1 byte`):** `0x00` = uncompressed raw data, `0x01` = Zstandard-compressed stream. Authenticated via AES-GCM Additional Authenticated Data (AAD) so header tampering is detected during decryption.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
