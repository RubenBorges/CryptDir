add_executable(cryptdir
    main.cpp
    encrypt_folder.cpp
    decrypt_folder.cpp
)

target_include_directories(cryptdir
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(cryptdir
    PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        PkgConfig::ZSTD
)

target_compile_options(cryptdir
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
)
