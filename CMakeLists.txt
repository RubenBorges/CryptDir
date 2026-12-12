cmake_minimum_required(VERSION 3.28)

project(CryptDir
    VERSION 1.0.0
    LANGUAGES CXX
)

# Enforce C++26
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile_commands.json for clangd LSP
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Default to Release if no build type is specified
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
endif()

# Locate OpenSSL
find_package(OpenSSL REQUIRED)

# Add source directory
add_subdirectory(src)
