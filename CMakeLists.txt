cmake_minimum_required(VERSION 3.23)
project(AdvancedFHE)

set(CMAKE_CXX_STANDARD 17)
option( BUILD_STATIC "Set to ON to include static versions of the library" OFF)

find_package(OpenFHE CONFIG REQUIRED )
if (OpenFHE_FOUND)
    message(STATUS "FOUND PACKAGE OpenFHE")
    message(STATUS "OpenFHE Version: ${BASE_OPENFHE_VERSION}")
    message(STATUS "OpenFHE installed as shared libraries: ${OpenFHE_SHARED}")
    message(STATUS "OpenFHE include files location: ${OpenFHE_INCLUDE}")
    message(STATUS "OpenFHE lib files location: ${OpenFHE_LIBDIR}")
    message(STATUS "OpenFHE Native Backend size: ${OpenFHE_NATIVE_SIZE}")
else()
    message(FATAL_ERROR "PACKAGE OpenFHE NOT FOUND")
endif ()

set( CMAKE_CXX_FLAGS ${OpenFHE_CXX_FLAGS} )

include_directories( ${OPENMP_INCLUDES} )
include_directories( ${OpenFHE_INCLUDE} )
include_directories( ${OpenFHE_INCLUDE}/third-party/include )
include_directories( ${OpenFHE_INCLUDE}/core )
include_directories( ${OpenFHE_INCLUDE}/pke )
include_directories( ${OpenFHE_INCLUDE}/binfhe )

link_directories( ${OpenFHE_LIBDIR} )
link_directories( ${OPENMP_LIBRARIES} )

if(BUILD_STATIC)
    set( CMAKE_EXE_LINKER_FLAGS "${OpenFHE_EXE_LINKER_FLAGS} -static")
    link_libraries( ${OpenFHE_STATIC_LIBRARIES} )
else()
    set( CMAKE_EXE_LINKER_FLAGS ${OpenFHE_EXE_LINKER_FLAGS} )
    link_libraries( ${OpenFHE_SHARED_LIBRARIES} )
endif()

add_executable(AdvancedFHE src/main.cpp src/CKKSController.cpp src/CKKSController.h src/Utils.h src/Logger.h)


target_link_libraries(AdvancedFHE PRIVATE
        OPENFHEpke
        OPENFHEcore
        OPENFHEbinfhe
        )

# CKKS integers -> BFV(t = 256) -> CKKS integers (needs the fork's "fresh" branch, OpenFHE 1.6.1)
add_executable(AdvancedFHEConv src/main_conv.cpp src/CKKSController.cpp src/CKKSController.h src/Utils.h)

target_link_libraries(AdvancedFHEConv PRIVATE
        OPENFHEpke
        OPENFHEcore
        OPENFHEbinfhe
        )

# SWIFFT (n = 64, m = 16, q = 256) in BFV between two CKKS ciphertexts (same OpenFHE requirement)
add_executable(AdvancedFHESwifft src/main_swifft.cpp src/CKKSController.cpp src/CKKSController.h src/Utils.h)

target_link_libraries(AdvancedFHESwifft PRIVATE
        OPENFHEpke
        OPENFHEcore
        OPENFHEbinfhe
        )

# SWIFFT (n = 64, m = 16, q = 256) in BFV between two CKKS ciphertexts (same OpenFHE requirement)
add_executable(AdvancedFHEOTS src/main_ots.cpp src/CKKSController.cpp src/CKKSController.h src/Utils.h)

target_link_libraries(AdvancedFHEOTS PRIVATE
        OPENFHEpke
        OPENFHEcore
        OPENFHEbinfhe
        )