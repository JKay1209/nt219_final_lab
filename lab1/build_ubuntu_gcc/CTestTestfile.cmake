# CMake generated Testfile for 
# Source directory: /home/jiakie/NT219/crypto_all_labs/lab1
# Build directory: /home/jiakie/NT219/crypto_all_labs/lab1/build_ubuntu_gcc
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[unit_tests]=] "/home/jiakie/NT219/crypto_all_labs/lab1/build_ubuntu_gcc/test_core")
set_tests_properties([=[unit_tests]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;136;add_test;/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;0;")
add_test([=[nist_kat]=] "/home/jiakie/NT219/crypto_all_labs/lab1/build_ubuntu_gcc/aestool" "--kat" "/home/jiakie/NT219/crypto_all_labs/lab1/kat/vectors.json")
set_tests_properties([=[nist_kat]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;141;add_test;/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;0;")
add_test([=[cli_negative]=] "/usr/bin/cmake" "-DTOOL=/home/jiakie/NT219/crypto_all_labs/lab1/build_ubuntu_gcc/aestool" "-DWORK=/home/jiakie/NT219/crypto_all_labs/lab1/build_ubuntu_gcc/cli_neg" "-P" "/home/jiakie/NT219/crypto_all_labs/lab1/tests/cli_negative.cmake")
set_tests_properties([=[cli_negative]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;146;add_test;/home/jiakie/NT219/crypto_all_labs/lab1/CMakeLists.txt;0;")
subdirs("_deps/catch2-build")
