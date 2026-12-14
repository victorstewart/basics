# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# Basics tracks Depos main: the bootstrap is a build of the fetched branch
# commit, never a pinned crates.io release, and the vendored .depos.cmake is
# that commit's helper byte for byte.

foreach(_basics_required_var IN ITEMS BASICS_SOURCE_DIR BASICS_DEPOS_SOURCE_DIR BASICS_DEPOS_COMMIT)
  if (NOT DEFINED ${_basics_required_var} OR "${${_basics_required_var}}" STREQUAL "")
    message(FATAL_ERROR "${_basics_required_var} is required.")
  endif()
endforeach()

file(READ "${BASICS_SOURCE_DIR}/depos.project.cmake" _basics_project_defaults)
if (_basics_project_defaults MATCHES "DEPOS_BOOTSTRAP_VERSION \"[0-9]")
  message(FATAL_ERROR "Basics must not pin DEPOS_BOOTSTRAP_VERSION; it builds Depos from its tracked branch.")
endif()
foreach(_basics_required_default IN ITEMS
  [[set(BASICS_DEPOS_GIT_URL "https://github.com/victorstewart/depos.git"]]
  [[set(BASICS_DEPOS_GIT_BRANCH "main"]]
  [[set(DEPOS_ALLOW_CARGO_BOOTSTRAP OFF CACHE BOOL "Basics builds Depos from its default branch" FORCE)]]
  [[hash-object --no-filters "${_basics_checked_in_interface}"]]
  [[cargo}" build --locked --release]]
)
  string(FIND "${_basics_project_defaults}" "${_basics_required_default}" _basics_default_index)
  if (_basics_default_index EQUAL -1)
    message(FATAL_ERROR "Basics depos.project.cmake lost its Depos track-main contract: ${_basics_required_default}")
  endif()
endforeach()

file(READ "${BASICS_SOURCE_DIR}/CMakeLists.txt" _basics_cmake)
string(FIND "${_basics_cmake}" "basics_require_depos_branch(BASICS_DEPOS_COMMIT)" _basics_require_index)
string(FIND "${_basics_cmake}" "depos_depend(" _basics_first_depend_index)
if (_basics_require_index EQUAL -1 OR NOT _basics_require_index LESS _basics_first_depend_index)
  message(FATAL_ERROR "Basics must build Depos from its branch before the first depos_depend.")
endif()

function(_basics_contract_git out_var)
  execute_process(
    COMMAND git -C "${BASICS_DEPOS_SOURCE_DIR}" ${ARGN}
    RESULT_VARIABLE _basics_git_result
    OUTPUT_VARIABLE _basics_git_stdout
    ERROR_VARIABLE _basics_git_stderr
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if (NOT _basics_git_result EQUAL 0)
    message(FATAL_ERROR "git ${ARGN} failed (${_basics_git_result}):\n${_basics_git_stderr}")
  endif()
  set(${out_var} "${_basics_git_stdout}" PARENT_SCOPE)
endfunction()

_basics_contract_git(_basics_depos_head rev-parse HEAD)
if (NOT _basics_depos_head STREQUAL BASICS_DEPOS_COMMIT)
  message(FATAL_ERROR "The Depos checkout is at ${_basics_depos_head}, not the configured commit ${BASICS_DEPOS_COMMIT}.")
endif()
_basics_contract_git(_basics_branch_interface rev-parse --verify "${BASICS_DEPOS_COMMIT}:.depos.cmake")
_basics_contract_git(_basics_vendored_interface hash-object --no-filters "${BASICS_SOURCE_DIR}/.depos.cmake")
if (NOT _basics_vendored_interface STREQUAL _basics_branch_interface)
  message(FATAL_ERROR
    "Basics .depos.cmake (${_basics_vendored_interface}) differs from Depos ${BASICS_DEPOS_COMMIT}'s "
    "(${_basics_branch_interface}).")
endif()
