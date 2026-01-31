import tempfile
from pathlib import Path

from repo_upgrader.scanner.python_scanner import PythonScanner
from repo_upgrader.scanner.java_scanner import JavaScanner
from repo_upgrader.scanner.dotnet_scanner import DotNetScanner
from repo_upgrader.scanner.cpp_scanner import CppScanner
from repo_upgrader.scanner.registry import ScannerRegistry


class TestPythonScanner:
    def test_detect_requirements_txt(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
        scanner = PythonScanner()
        assert scanner.detect(tmp_path) is True

    def test_detect_no_python(self, tmp_path):
        (tmp_path / "README.md").write_text("hello")
        scanner = PythonScanner()
        assert scanner.detect(tmp_path) is False

    def test_scan_requirements_txt(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "flask==2.0.0\nrequests>=2.28.0\nnumpy\n# comment\n"
        )
        scanner = PythonScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 3
        assert deps[0].name == "flask"
        assert deps[0].current_version == "2.0.0"
        assert deps[1].name == "requests"
        assert deps[1].current_version == "2.28.0"
        assert deps[2].name == "numpy"
        assert deps[2].current_version is None

    def test_scan_patterns_eval(self, tmp_path):
        (tmp_path / "bad.py").write_text("result = eval(user_input)\n")
        # Need a marker so detect works
        (tmp_path / "requirements.txt").write_text("")
        scanner = PythonScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "eval() usage"
        assert patterns[0].severity == "critical"

    def test_scan_patterns_pickle(self, tmp_path):
        (tmp_path / "ser.py").write_text("data = pickle.loads(raw)\n")
        (tmp_path / "requirements.txt").write_text("")
        scanner = PythonScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "pickle deserialization"

    def test_scan_patterns_os_system(self, tmp_path):
        (tmp_path / "run.py").write_text("os.system('rm -rf /')\n")
        (tmp_path / "requirements.txt").write_text("")
        scanner = PythonScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert any(p.pattern_name == "os.system() usage" for p in patterns)

    def test_yaml_safe_load_no_match(self, tmp_path):
        (tmp_path / "cfg.py").write_text("data = yaml.safe_load(f)\n")
        (tmp_path / "requirements.txt").write_text("")
        scanner = PythonScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert not any(p.pattern_name == "yaml.load() without SafeLoader" for p in patterns)

    def test_scan_pyproject_toml(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "foo"\ndependencies = [\n'
            '    "requests>=2.28.0",\n'
            '    "click",\n'
            "]\n"
        )
        scanner = PythonScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 2
        assert deps[0].name == "requests"
        assert deps[1].name == "click"


class TestJavaScanner:
    def test_detect_pom(self, tmp_path):
        (tmp_path / "pom.xml").write_text("<project></project>")
        scanner = JavaScanner()
        assert scanner.detect(tmp_path) is True

    def test_detect_gradle(self, tmp_path):
        (tmp_path / "build.gradle").write_text("apply plugin: 'java'")
        scanner = JavaScanner()
        assert scanner.detect(tmp_path) is True

    def test_detect_no_java(self, tmp_path):
        (tmp_path / "README.md").write_text("hello")
        scanner = JavaScanner()
        assert scanner.detect(tmp_path) is False

    def test_scan_pom_xml(self, tmp_path):
        pom_content = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.20</version>
    </dependency>
  </dependencies>
</project>"""
        (tmp_path / "pom.xml").write_text(pom_content)
        scanner = JavaScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "org.springframework:spring-core"
        assert deps[0].current_version == "5.3.20"

    def test_scan_gradle_deps(self, tmp_path):
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n"
            "    implementation 'com.google.guava:guava:31.1-jre'\n"
            "}\n"
        )
        scanner = JavaScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "com.google.guava:guava"
        assert deps[0].current_version == "31.1-jre"

    def test_scan_patterns_runtime_exec(self, tmp_path):
        (tmp_path / "pom.xml").write_text("<project></project>")
        (tmp_path / "Bad.java").write_text(
            "Runtime.getRuntime().exec(cmd);\n"
        )
        scanner = JavaScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "Runtime.exec() usage"


class TestDotNetScanner:
    def test_detect_csproj(self, tmp_path):
        (tmp_path / "App.csproj").write_text("<Project></Project>")
        scanner = DotNetScanner()
        assert scanner.detect(tmp_path) is True

    def test_detect_no_dotnet(self, tmp_path):
        (tmp_path / "README.md").write_text("hello")
        scanner = DotNetScanner()
        assert scanner.detect(tmp_path) is False

    def test_scan_csproj(self, tmp_path):
        csproj = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog" Version="2.12.0" />
  </ItemGroup>
</Project>"""
        (tmp_path / "App.csproj").write_text(csproj)
        scanner = DotNetScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 2
        assert deps[0].name == "Newtonsoft.Json"
        assert deps[0].current_version == "13.0.1"

    def test_scan_packages_config(self, tmp_path):
        pkg = """<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="12.0.3" />
</packages>"""
        (tmp_path / "packages.config").write_text(pkg)
        scanner = DotNetScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "Newtonsoft.Json"

    def test_scan_patterns_binary_formatter(self, tmp_path):
        (tmp_path / "App.csproj").write_text("<Project></Project>")
        (tmp_path / "Bad.cs").write_text(
            "var bf = new BinaryFormatter();\n"
        )
        scanner = DotNetScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "BinaryFormatter usage"


class TestCppScanner:
    def test_detect_cmake(self, tmp_path):
        (tmp_path / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.10)")
        scanner = CppScanner()
        assert scanner.detect(tmp_path) is True

    def test_detect_no_cpp(self, tmp_path):
        (tmp_path / "README.md").write_text("hello")
        scanner = CppScanner()
        assert scanner.detect(tmp_path) is False

    def test_scan_conanfile(self, tmp_path):
        (tmp_path / "conanfile.txt").write_text(
            "[requires]\nboost/1.80.0\nfmt/9.1.0\n"
        )
        scanner = CppScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 2
        assert deps[0].name == "boost"
        assert deps[0].current_version == "1.80.0"

    def test_scan_vcpkg_json(self, tmp_path):
        import json
        (tmp_path / "vcpkg.json").write_text(
            json.dumps({"dependencies": ["fmt", {"name": "boost", "version>=": "1.80"}]})
        )
        scanner = CppScanner()
        deps = scanner.scan_dependencies(tmp_path)
        assert len(deps) == 2
        assert deps[0].name == "fmt"
        assert deps[1].name == "boost"
        assert deps[1].current_version == "1.80"

    def test_scan_patterns_strcpy(self, tmp_path):
        (tmp_path / "CMakeLists.txt").write_text("project(test)")
        (tmp_path / "main.c").write_text('strcpy(buf, src);\n')
        scanner = CppScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "strcpy() usage"

    def test_scan_patterns_gets(self, tmp_path):
        (tmp_path / "CMakeLists.txt").write_text("project(test)")
        (tmp_path / "main.c").write_text("gets(buffer);\n")
        scanner = CppScanner()
        patterns = scanner.scan_patterns(tmp_path)
        assert len(patterns) == 1
        assert patterns[0].pattern_name == "gets() usage"
        assert patterns[0].severity == "critical"


class TestScannerRegistry:
    def test_get_applicable_scanners_python(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask==2.0\n")
        scanners = ScannerRegistry.get_applicable_scanners(tmp_path)
        languages = [s.language for s in scanners]
        assert "Python" in languages

    def test_get_applicable_scanners_none(self, tmp_path):
        (tmp_path / "README.md").write_text("hello")
        scanners = ScannerRegistry.get_applicable_scanners(tmp_path)
        assert len(scanners) == 0
