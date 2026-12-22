cmake_minimum_required(VERSION 3.16)
project(BstuCipher LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(cipher_sources
    src/cipher.c
    src/letters.c
    src/bytes.c
    src/feistel.c
)

add_library(cipher_static STATIC ${cipher_sources})
add_library(cipher_shared SHARED ${cipher_sources})
set_target_properties(cipher_shared PROPERTIES OUTPUT_NAME cipher)
target_compile_definitions(cipher_shared
    PRIVATE CIPHER_BUILD_DLL
    INTERFACE CIPHER_USE_DLL
)

target_include_directories(cipher_static PUBLIC include)
target_include_directories(cipher_shared PUBLIC include)

if(WIN32)
    add_executable(cipher_cli app/cipher_cli.c)
    target_link_libraries(cipher_cli PRIVATE cipher_static)
endif()

include(CTest)
if(BUILD_TESTING)
    foreach(kind IN ITEMS static shared)
        add_executable(cipher_test_${kind} tests/test_cipher.c)
        target_link_libraries(cipher_test_${kind} PRIVATE cipher_${kind})
        add_test(NAME cipher_${kind}_checks COMMAND cipher_test_${kind})
    endforeach()
endif()
