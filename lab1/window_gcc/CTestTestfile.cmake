# CMake generated Testfile for 
# Source directory: D:/UIT/NT219_MMH/nt219_lab/lab1
# Build directory: D:/UIT/NT219_MMH/nt219_lab/lab1/window_gcc
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test("unit_tests" "D:/UIT/NT219_MMH/nt219_lab/lab1/window_gcc/test_core.exe")
set_tests_properties("unit_tests" PROPERTIES  _BACKTRACE_TRIPLES "D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;136;add_test;D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;0;")
add_test("nist_kat" "D:/UIT/NT219_MMH/nt219_lab/lab1/window_gcc/aes_tool.exe" "--kat" "D:/UIT/NT219_MMH/nt219_lab/lab1/kat/vectors.json")
set_tests_properties("nist_kat" PROPERTIES  _BACKTRACE_TRIPLES "D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;141;add_test;D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;0;")
add_test("cli_negative" "C:/msys64/mingw64/bin/cmake.exe" "-DTOOL=D:/UIT/NT219_MMH/nt219_lab/lab1/window_gcc/aes_tool.exe" "-DWORK=D:/UIT/NT219_MMH/nt219_lab/lab1/window_gcc/cli_neg" "-P" "D:/UIT/NT219_MMH/nt219_lab/lab1/tests/cli_neg.cmake")
set_tests_properties("cli_negative" PROPERTIES  _BACKTRACE_TRIPLES "D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;146;add_test;D:/UIT/NT219_MMH/nt219_lab/lab1/CMakeLists.txt;0;")
subdirs("_deps/catch2-build")
