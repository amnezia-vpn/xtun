foreach(_var GO PATCH PATCH_DIR OUT)
    if(NOT ${_var})
        message(FATAL_ERROR "prepare_goroot: ${_var} is not set")
    endif()
endforeach()

execute_process(
    COMMAND ${CMAKE_COMMAND} -E env GOTOOLCHAIN=local ${GO} env GOROOT
    OUTPUT_VARIABLE _goroot
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY)
file(TO_CMAKE_PATH "${_goroot}" _goroot)
if(NOT IS_DIRECTORY "${_goroot}/src/runtime")
    message(FATAL_ERROR "prepare_goroot: no Go sources in '${_goroot}'")
endif()

file(GLOB _patches ${PATCH_DIR}/*.diff)
list(SORT _patches)
if(NOT _patches)
    message(FATAL_ERROR "prepare_goroot: no patches in '${PATCH_DIR}'")
endif()

file(REMOVE_RECURSE ${OUT})
file(GLOB _entries RELATIVE ${_goroot} ${_goroot}/*)
list(REMOVE_ITEM _entries api doc misc test)
foreach(_entry IN LISTS _entries)
    file(COPY ${_goroot}/${_entry} DESTINATION ${OUT})
endforeach()

foreach(_patch IN LISTS _patches)
    execute_process(
        COMMAND ${PATCH} -p1 -f -N -r- -d ${OUT} -i ${_patch}
        COMMAND_ERROR_IS_FATAL ANY)
endforeach()

file(TOUCH ${OUT}/.prepared)
