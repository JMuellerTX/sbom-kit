"""Copy-ready Conan 2 recipe isolating build/test dependencies from production SBOMs."""

from conan import ConanFile
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout


class ExampleEnterpriseCppConan(ConanFile):
    """Example Conan 2 recipe separating runtime requirements from tool_requires / test_requires."""

    name = "example-enterprise-cpp"
    version = "1.0.0"
    package_type = "application"
    license = "Proprietary"
    settings = ("os", "compiler", "build_type", "arch")
    options = {"with_tests": [True, False]}
    default_options = {"with_tests": False}
    exports_sources = ("CMakeLists.txt", "src/*", "include/*")

    def layout(self) -> None:
        cmake_layout(self)

    def requirements(self) -> None:
        # Shipping runtime/link dependencies included in production SBOMs:
        self.requires("openssl/3.2.1")
        self.requires("zlib/1.3.1")

    def build_requirements(self) -> None:
        # Build tools and unit-test frameworks MUST use tool_requires / test_requires
        # (never self.requires) so they stay in context="build" / "test" and are
        # excluded from production release SBOMs.
        self.tool_requires("cmake/3.29.0")
        self.test_requires("gtest/1.14.0")

    def generate(self) -> None:
        deps = CMakeDeps(self)
        deps.generate()

        tc = CMakeToolchain(self)
        tc.variables["BUILD_TESTING"] = bool(self.options.with_tests)
        tc.variables["SBOM_RELEASE_SHIP"] = not bool(self.options.with_tests)
        tc.generate()

        # Optional native Conan 2 CycloneDX 1.6 SBOM generation inside generate():
        #
        # from pathlib import Path
        # from conan.tools.sbom import cyclonedx_1_6
        #
        # sbom_json = cyclonedx_1_6(self, add_build=False, add_tests=False)
        # Path(self.generators_folder, "cpp.cdx.json").write_text(sbom_json, encoding="utf-8")

    def build(self) -> None:
        cmake = CMake(self)
        cmake.configure()
        cmake.build()
