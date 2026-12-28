cmake_minimum_required(VERSION 4.2)
project(kast_xmpp_demo LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 REQUIRED COMPONENTS Core Network)
find_package(QXmppQt6 REQUIRED)

set(EG_ROOT "$ENV{HOME}/projects/electionguard-core2" CACHE PATH "ElectionGuard source directory")
set(EG_LIB_DIR "${EG_ROOT}/build/libs/Linux/x64/Release/src" CACHE PATH "ElectionGuard library directory")
if(NOT EXISTS "${EG_LIB_DIR}/libelectionguard.so")
    message(FATAL_ERROR "libelectionguard.so not found in ${EG_LIB_DIR}; set EG_LIB_DIR")
endif()

add_executable(kast_xmpp_demo main.cpp ballot.cpp)
target_include_directories(kast_xmpp_demo PRIVATE "${EG_ROOT}/include")
target_link_libraries(kast_xmpp_demo PRIVATE Qt6::Core Qt6::Network QXmpp::QXmpp "${EG_LIB_DIR}/libelectionguard.so")
set_target_properties(kast_xmpp_demo PROPERTIES BUILD_RPATH "${EG_LIB_DIR}")

enable_testing()
add_test(NAME ballot_round_trip COMMAND kast_xmpp_demo --self-test)
