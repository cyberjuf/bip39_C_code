cmake_minimum_required(VERSION 3.16)

project(bip39_c_code LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# bip39tools.c has a .c extension but uses C++ features such as nullptr.
set_source_files_properties(bip39tools.c PROPERTIES LANGUAGE CXX)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(ICU REQUIRED COMPONENTS uc)
find_package(wxWidgets COMPONENTS core base)

add_library(bip39_core STATIC bip39_core.cpp)
target_link_libraries(bip39_core PUBLIC OpenSSL::Crypto ICU::uc)

add_executable(bip39tools bip39tools.c)
target_link_libraries(bip39tools PRIVATE bip39_core)

if(wxWidgets_FOUND)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(QRENCODE REQUIRED IMPORTED_TARGET libqrencode)
    include(${wxWidgets_USE_FILE})
    add_executable(bip39gui bip39_gui.cpp)
    target_link_libraries(bip39gui PRIVATE bip39_core PkgConfig::QRENCODE ${wxWidgets_LIBRARIES})
else()
    message(WARNING "wxWidgets not found; skipping bip39gui target.")
endif()
