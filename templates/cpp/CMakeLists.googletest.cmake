# ==============================================================================
# CMakeLists.googletest.cmake — Test-Only Google Test Isolation Pattern
# ==============================================================================
# Copy this snippet into your root or tests CMakeLists.txt.
#
# CRITICAL SBOM & SUPPLY-CHAIN RULES:
# 1. NEVER place Google Test under `third_party/` (source scanners such as Syft
#    and Trivy inspect `third_party/` and will emit googletest into production
#    SBOMs). Always store vendored test frameworks under `tests/third_party/`.
# 2. NEVER link `GTest::gtest`, `GTest::gtest_main`, or `GTest::gmock` into any
#    shipping library or executable target.
# 3. For release and SBOM generation builds, explicitly pass
#    `-DBUILD_TESTING=OFF -DSBOM_RELEASE_SHIP=ON`.
# 4. NEVER pass test targets (`example_unit_tests`) to `install(TARGETS ...)`.
#
# WINDOWS MSVC TOOLCHAIN NOTE (VS < 2026 / v143):
#   Pin Visual Studio 2022 (17.x) and toolset `v143` when configuring on Windows:
#     cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -T v143 -DBUILD_TESTING=OFF -DSBOM_RELEASE_SHIP=ON
#   Do NOT use VS 2026 / toolset `v145` (`195`) when Orbit 1.43 ABI compatibility
#   is required.
# ==============================================================================

# Default BUILD_TESTING to OFF so release/SBOM builds omit test targets by default.
option(BUILD_TESTING "Build unit test suite (keep OFF for release and SBOM builds)" OFF)
option(SBOM_RELEASE_SHIP "Force-disable test targets during release packaging and SBOM builds" OFF)
include(CTest)

if(BUILD_TESTING AND NOT SBOM_RELEASE_SHIP)
    # Prevent GoogleTest from installing headers/libs into the release staging prefix
    # and preserve MSVC /MD (/MDd) runtime linkage consistency on Windows.
    set(INSTALL_GTEST OFF CACHE BOOL "Disable GoogleTest install rules" FORCE)
    set(gtest_force_shared_crt ON CACHE BOOL "Use shared CRT on Windows" FORCE)

    # Load strictly from tests/third_party/googletest/ — NEVER third_party/googletest/
    add_subdirectory(
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/third_party/googletest"
        EXCLUDE_FROM_ALL
    )

    # Example test-only executable (EXCLUDE_FROM_ALL; never included in install rules)
    add_executable(example_unit_tests EXCLUDE_FROM_ALL
        tests/unit/test_main.cpp
    )

    target_link_libraries(example_unit_tests
        PRIVATE
            # Replace with your shipping library target under test:
            # example_core_lib
            GTest::gtest_main
    )

    include(GoogleTest)
    gtest_discover_tests(example_unit_tests)
endif()
