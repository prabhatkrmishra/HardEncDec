cmake_minimum_required(VERSION 3.20)
file(STRINGS "HardEncDec/Version.h" version_line REGEX "APP_VERSION")
string(REGEX MATCH "[0-9]+[.][0-9]+[.][0-9]+" app_version "${version_line}")
project(HardEncDec VERSION ${app_version} LANGUAGES CXX)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
add_executable(HardEncDec
    HardEncDec/HardEncDec.cpp
    HardEncDec/Crypto.cpp
    HardEncDec/EncDecUtils.cpp
    HardEncDec/CliStyle.cpp
    HardEncDec/AtomicOutput.cpp)
target_compile_features(HardEncDec PRIVATE cxx_std_20)
target_link_libraries(HardEncDec PRIVATE OpenSSL::Crypto Threads::Threads)
if(WIN32)
    target_link_libraries(HardEncDec PRIVATE advapi32 crypt32 ws2_32 user32 bcrypt)
endif()
if(MINGW)
    target_link_options(HardEncDec PRIVATE -municode)
endif()
if(MSVC)
    target_compile_options(HardEncDec PRIVATE /W4 /utf-8 /permissive-)
else()
    target_compile_options(HardEncDec PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    foreach(group IN ITEMS Quick Legacy Renames Boundaries Failures Changes Batch Metadata Interrupted)
        add_test(NAME ${group} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/regression.py" $<TARGET_FILE:HardEncDec> ${group})
        set_tests_properties(${group} PROPERTIES TIMEOUT 1800)
    endforeach()
endif()
