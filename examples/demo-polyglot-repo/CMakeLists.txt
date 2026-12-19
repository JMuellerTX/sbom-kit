cmake_minimum_required(VERSION 3.20)
project(DemoPolyglotApp VERSION 1.2.3 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BUILD_TESTING "Build unit test targets (never enabled for shipping builds)" OFF)

add_executable(ExampleApp src/main.cpp)

if(BUILD_TESTING)
    enable_testing()
    include_directories(tests/third_party/googletest)
    add_executable(ExampleAppTests tests/unit_tests.cpp)
    add_test(NAME ExampleAppUnitTests COMMAND ExampleAppTests)
endif()
