# ==============================================================================
# conan_vs2022_v143.profile — Pinned Windows MSVC Toolchain Profile (VS < 2026)
# ==============================================================================
# Usage:
#   conan graph info . --profile:host=conan_vs2022_v143.profile --profile:build=conan_vs2022_v143.profile --format=json > conan_graph.json
#   conan install . --profile:host=conan_vs2022_v143.profile --profile:build=conan_vs2022_v143.profile --build=missing
#
# CRITICAL TOOLCHAIN PINNING (Orbit 1.43 & VS < 2026):
#   Orbit 1.43 and prebuilt v143 binary dependencies strictly require Visual Studio
#   < 2026 (Visual Studio 2022 / 17.x) with MSVC compiler.version=193 and
#   compiler.toolset=v143.
#   Do NOT upgrade to compiler.version=195 or compiler.toolset=v145 (VS 2026 / 18.x).
#   Always verify the CI agent with Assert-ToolchainPin.ps1 before building.
# ==============================================================================

[settings]
os=Windows
arch=x86_64
compiler=msvc
compiler.version=193
compiler.toolset=v143
compiler.runtime=dynamic
compiler.runtime_type=Release
compiler.cppstd=17
build_type=Release

[conf]
tools.cmake.cmaketoolchain:generator=Visual Studio 17 2022
tools.cmake.cmaketoolchain:toolset_arch=x64
