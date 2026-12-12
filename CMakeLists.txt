cmake_minimum_required(VERSION 3.16)

project(bip39_c_code LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# bip39tools.c has a .c extension but uses C++ features such as nullptr.
set_source_files_properties(bip39tools.c PROPERTIES LANGUAGE CXX)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_executable(bip39tools bip39tools.c)
target_link_libraries(bip39tools PRIVATE OpenSSL::Crypto)
