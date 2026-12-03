# Detect a custom header/system library mismatch before building a plugin.
include(CMakePushCheckState)
if(NOT CMAKE_CROSSCOMPILING)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_LIBRARIES OpenSSL::Crypto)
  set(_pqsec_openssl_probe [=[

    #include <openssl/crypto.h>
    #include <openssl/evp.h>
    #include <openssl/opensslv.h>
    int main(void) {
      const char *names[] = {"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "ML-DSA-65", "ML-DSA-87"};
      unsigned int i;
      if (OpenSSL_version_num() < 0x30600000L ||
          (OpenSSL_version_num() & 0xffff0000L) != (OPENSSL_VERSION_NUMBER & 0xffff0000L)) return 1;
      for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(0, names[i], 0);
        if (!ctx) return 2;
        EVP_PKEY_CTX_free(ctx);
      }
      return 0;
    }
]=])
  if(CMAKE_CXX_COMPILER_LOADED)
    include(CheckCXXSourceRuns)
    check_cxx_source_runs("${_pqsec_openssl_probe}" PQSEC_OPENSSL_RUNTIME_OK)
  else()
    include(CheckCSourceRuns)
    check_c_source_runs("${_pqsec_openssl_probe}" PQSEC_OPENSSL_RUNTIME_OK)
  endif()
  cmake_pop_check_state()
  if(NOT PQSEC_OPENSSL_RUNTIME_OK)
    message(FATAL_ERROR "PQSec requires matching OpenSSL 3.6+ headers and runtime with all five PQ algorithms. Check OPENSSL_CRYPTO_LIBRARY, OPENSSL_INCLUDE_DIR and the runtime library path; use a fresh build directory after correcting them.")
  endif()
endif()
