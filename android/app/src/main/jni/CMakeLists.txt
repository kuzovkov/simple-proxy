cmake_minimum_required(VERSION 3.18.1)

project(simpleproxyvpn)

# The native engine is a thin JNI shim (simpleproxy_vpn.c) that delegates all
# packet processing to the Go tun2socks bridge (libsimpleproxy_bridge.so).
#
# The bridge .so files are prebuilt per-ABI by android/build_bridge.sh and live
# in app/src/main/jniLibs/<abi>/. We link this shim against the bridge for the
# current ABI so the exported JNI symbols resolve at load time.
#
# NOTE: sha256.c / hmac.c are NO LONGER compiled here — HMAC-SHA256 is now done
# by the Go bridge (crypto/hmac + crypto/sha256), matching hmac.c exactly.

# Locate the prebuilt bridge for the current ABI (ANDROID_ABI is set by AGP).
set(BRIDGE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI})
set(BRIDGE_LIB ${BRIDGE_DIR}/libsimpleproxy_bridge.so)

if(NOT EXISTS ${BRIDGE_LIB})
    message(FATAL_ERROR
        "Prebuilt Go bridge not found: ${BRIDGE_LIB}\n"
        "Run android/build_bridge.sh first to build libsimpleproxy_bridge.so.")
endif()

# Thin JNI shim shared library.
add_library(simpleproxy_vpn SHARED simpleproxy_vpn.c)

# Android log library (used by the shim's LOGI/LOGE macros).
find_library(log-lib log)

target_link_libraries(simpleproxy_vpn
    ${log-lib}
    ${BRIDGE_LIB}
)