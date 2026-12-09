cmake_minimum_required(VERSION 3.20)
project(SecureRailwayControlSystem LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SRCS_ENABLE_SANITIZERS "Enable ASan and UBSan on fuzzer target" ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
    -Wformat=2
    -Wformat-security
)

add_library(srcs_core STATIC
    security/crypto/sha256.c
    security/crypto/ed25519.c
    security/bootloader/secure_boot.c
    security/auth/rbac.c
    security/ota/ota_manager.c
    communication/can_protocol.c
    communication/canfd_protocol.cpp
    communication/mqtt_tls_client.cpp
    controllers/common/sensors.c
    controllers/traction/traction_logic.c
    controllers/braking/braking_logic.c
    controllers/door/door_logic.c
    controllers/diagnostics/diag_logic.c
    controllers/ctcu_linux/ctcu_engine.cpp
)

target_include_directories(srcs_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(srcs_core PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

add_executable(ctcu_daemon
    controllers/ctcu_linux/main.cpp
)
target_link_libraries(ctcu_daemon PRIVATE srcs_core)

add_executable(srcs_fw_signer
    security/bootloader/fw_signer_tool.cpp
)
target_link_libraries(srcs_fw_signer PRIVATE srcs_core)

add_executable(srcs_unit_tests
    tests/unit/test_suite.cpp
)
target_link_libraries(srcs_unit_tests PRIVATE srcs_core)

add_executable(srcs_fuzz_parsers
    tests/security/fuzz_parsers.cpp
)
target_link_libraries(srcs_fuzz_parsers PRIVATE srcs_core)
if(SRCS_ENABLE_SANITIZERS AND NOT WIN32)
    target_compile_options(srcs_fuzz_parsers PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(srcs_fuzz_parsers PRIVATE -fsanitize=address,undefined)
endif()

enable_testing()
add_test(NAME srcs_unit_tests COMMAND srcs_unit_tests)
add_test(NAME srcs_fuzz_parsers COMMAND srcs_fuzz_parsers --iterations=15000)
