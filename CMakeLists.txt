# The following five lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.22)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(espkvm)

idf_build_get_property(kvm_built_components BUILD_COMPONENTS)
file(GLOB kvm_component_dirs ${CMAKE_CURRENT_LIST_DIR}/components/*)
# esp_tinyusb sits in components/ but is vendored, so it is not ours to police.
set(kvm_vendored_components esp_tinyusb)
set(kvm_own_components main)
foreach(dir ${kvm_component_dirs})
    if(IS_DIRECTORY ${dir})
        get_filename_component(name ${dir} NAME)
        if(NOT name IN_LIST kvm_vendored_components)
            list(APPEND kvm_own_components ${name})
        endif()
    endif()
endforeach()
foreach(comp ${kvm_own_components})
    if(comp IN_LIST kvm_built_components)
        idf_component_get_property(lib ${comp} COMPONENT_LIB)
        get_target_property(lib_type ${lib} TYPE)
        if(NOT lib_type STREQUAL "INTERFACE_LIBRARY")
            target_compile_options(${lib} PRIVATE -Werror=unused-function)
        endif()
    endif()
endforeach()
