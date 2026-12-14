# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# Depos is first-party, so Basics builds it from its default branch rather than
# installing a crates.io release. Every configure fetches the branch, resolves it
# to one commit, and builds that commit's clean tree with its own Cargo.lock.
# The .depos.cmake checked in here must be byte-identical to that commit's, or
# configure stops. The minimum version is a floor, not a pin.
#
# There is no offline fallback to an older checkout: when the fetch fails,
# configure stops and names the URL. An offline or air-gapped build points
# BASICS_DEPOS_GIT_URL at a mirror, local clone or git bundle carrying
# BASICS_DEPOS_GIT_BRANCH, which is checked the same way.
set(BASICS_DEPOS_GIT_URL "https://github.com/victorstewart/depos.git"
  CACHE STRING "Depos repository Basics builds its bootstrap executable from")
set(BASICS_DEPOS_GIT_BRANCH "main"
  CACHE STRING "Depos branch Basics tracks")
set(BASICS_DEPOS_MINIMUM_VERSION "0.5.8")
# The project-local runtime is always the branch build; never fall back to a
# crates.io release.
set(DEPOS_ALLOW_CARGO_BOOTSTRAP OFF CACHE BOOL "Basics builds Depos from its default branch" FORCE)

function(_basics_depos_git)
  execute_process(
    COMMAND git ${ARGN}
    RESULT_VARIABLE _basics_git_result
    OUTPUT_VARIABLE _basics_git_stdout
    ERROR_VARIABLE _basics_git_stderr
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if (NOT _basics_git_result EQUAL 0)
    message(FATAL_ERROR "git ${ARGN} failed (${_basics_git_result}):\n${_basics_git_stderr}")
  endif()
  set(BASICS_DEPOS_GIT_STDOUT "${_basics_git_stdout}" PARENT_SCOPE)
endfunction()

# Fetch BASICS_DEPOS_GIT_BRANCH under DEPOS_BOOTSTRAP_DIR, check out the commit
# it names, and return the source root, commit and Cargo version.
function(basics_fetch_depos_branch out_source out_commit out_version)
  set(_basics_depos_source "${DEPOS_BOOTSTRAP_DIR}/source")
  if (EXISTS "${_basics_depos_source}/.git")
    execute_process(
      COMMAND git -C "${_basics_depos_source}" remote get-url origin
      OUTPUT_VARIABLE _basics_depos_origin
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET
    )
    if (NOT _basics_depos_origin STREQUAL BASICS_DEPOS_GIT_URL)
      file(REMOVE_RECURSE "${_basics_depos_source}")
    endif()
  endif()
  if (NOT EXISTS "${_basics_depos_source}/.git")
    file(REMOVE_RECURSE "${_basics_depos_source}")
    file(MAKE_DIRECTORY "${DEPOS_BOOTSTRAP_DIR}")
    set(_basics_depos_fetch clone --quiet --no-tags --single-branch --branch "${BASICS_DEPOS_GIT_BRANCH}"
      "${BASICS_DEPOS_GIT_URL}" "${_basics_depos_source}")
  else()
    set(_basics_depos_fetch -C "${_basics_depos_source}" fetch --quiet --no-tags --prune origin
      "+refs/heads/${BASICS_DEPOS_GIT_BRANCH}:refs/remotes/origin/${BASICS_DEPOS_GIT_BRANCH}")
  endif()
  execute_process(
    COMMAND git ${_basics_depos_fetch}
    RESULT_VARIABLE _basics_depos_fetch_result
    ERROR_VARIABLE _basics_depos_fetch_stderr
  )
  if (NOT _basics_depos_fetch_result EQUAL 0)
    message(FATAL_ERROR
      "Could not fetch Depos ${BASICS_DEPOS_GIT_BRANCH} from ${BASICS_DEPOS_GIT_URL}:\n"
      "${_basics_depos_fetch_stderr}"
      "Basics builds Depos from that branch on every configure and does not reuse an older "
      "checkout. Offline or air-gapped, pass -DBASICS_DEPOS_GIT_URL=<mirror, local clone or git "
      "bundle> carrying ${BASICS_DEPOS_GIT_BRANCH}.")
  endif()

  # Resolve the branch once; everything below is keyed to this commit, not the
  # branch name.
  _basics_depos_git(-C "${_basics_depos_source}" rev-parse --verify
    "refs/remotes/origin/${BASICS_DEPOS_GIT_BRANCH}^{commit}")
  set(_basics_depos_commit "${BASICS_DEPOS_GIT_STDOUT}")
  _basics_depos_git(-C "${_basics_depos_source}" checkout --quiet --force --detach "${_basics_depos_commit}")
  _basics_depos_git(-C "${_basics_depos_source}" clean -ffdxq)
  _basics_depos_git(-C "${_basics_depos_source}" rev-parse HEAD)
  set(_basics_depos_head "${BASICS_DEPOS_GIT_STDOUT}")
  _basics_depos_git(-C "${_basics_depos_source}" status --porcelain --untracked-files=all --ignored)
  if (NOT _basics_depos_head STREQUAL _basics_depos_commit OR NOT "${BASICS_DEPOS_GIT_STDOUT}" STREQUAL "")
    message(FATAL_ERROR
      "Depos checkout ${_basics_depos_source} is not a clean tree at ${_basics_depos_commit} "
      "(HEAD ${_basics_depos_head}):\n${BASICS_DEPOS_GIT_STDOUT}")
  endif()

  # .depos.cmake is the entry point CMake has already loaded, so it cannot be
  # swapped here. Compare its bytes with the commit's blob and fail closed.
  set(_basics_checked_in_interface "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.depos.cmake")
  _basics_depos_git(-C "${_basics_depos_source}" rev-parse --verify "${_basics_depos_commit}:.depos.cmake")
  set(_basics_branch_interface_blob "${BASICS_DEPOS_GIT_STDOUT}")
  _basics_depos_git(-C "${_basics_depos_source}" hash-object --no-filters "${_basics_checked_in_interface}")
  if (NOT BASICS_DEPOS_GIT_STDOUT STREQUAL _basics_branch_interface_blob)
    message(FATAL_ERROR
      "Depos ${BASICS_DEPOS_GIT_BRANCH} (${_basics_depos_commit}) changed .depos.cmake. Copy "
      "${_basics_depos_source}/.depos.cmake over ${_basics_checked_in_interface} and reconfigure.")
  endif()

  file(STRINGS "${_basics_depos_source}/cli/Cargo.toml" _basics_depos_version_line
    REGEX "^version = \"[^\"]+\"$" LIMIT_COUNT 1)
  string(REGEX REPLACE "^version = \"([^\"]+)\"$" "\\1" _basics_depos_version "${_basics_depos_version_line}")
  if (NOT _basics_depos_version MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+" OR
      _basics_depos_version VERSION_LESS BASICS_DEPOS_MINIMUM_VERSION)
    message(FATAL_ERROR
      "Depos ${BASICS_DEPOS_GIT_BRANCH} (${_basics_depos_commit}) is version '${_basics_depos_version}'; "
      "Basics needs at least ${BASICS_DEPOS_MINIMUM_VERSION}.")
  endif()
  set(${out_source} "${_basics_depos_source}" PARENT_SCOPE)
  set(${out_commit} "${_basics_depos_commit}" PARENT_SCOPE)
  set(${out_version} "${_basics_depos_version}" PARENT_SCOPE)
endfunction()

function(_basics_require_depos_version executable version)
  execute_process(
    COMMAND "${executable}" --version
    RESULT_VARIABLE _basics_depos_version_result
    OUTPUT_VARIABLE _basics_depos_version_stdout
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
  )
  if (NOT _basics_depos_version_result EQUAL 0 OR NOT _basics_depos_version_stdout STREQUAL "depos ${version}")
    message(FATAL_ERROR
      "Basics requires Depos ${version} from ${BASICS_DEPOS_GIT_BRANCH}, but ${executable} reported "
      "'${_basics_depos_version_stdout}' (result ${_basics_depos_version_result}).")
  endif()
endfunction()

# Build the checked-out commit with its Cargo.lock and install it as the
# project-local runtime that .depos.cmake resolves. Cargo rebuilds only when the
# branch moved.
function(basics_build_depos_branch source_dir version)
  if (DEFINED DEPOS_CARGO_EXECUTABLE AND NOT "${DEPOS_CARGO_EXECUTABLE}" STREQUAL "")
    set(_basics_cargo "${DEPOS_CARGO_EXECUTABLE}")
  else()
    find_program(_basics_cargo cargo)
  endif()
  if (NOT _basics_cargo)
    message(FATAL_ERROR "cargo was not found; cannot build Depos from ${BASICS_DEPOS_GIT_BRANCH}.")
  endif()
  set(_basics_depos_target "${DEPOS_BOOTSTRAP_DIR}/target")
  execute_process(
    COMMAND "${_basics_cargo}" build --locked --release --quiet -p depos
      --manifest-path "${source_dir}/Cargo.toml" --target-dir "${_basics_depos_target}"
    RESULT_VARIABLE _basics_cargo_result
    ERROR_VARIABLE _basics_cargo_stderr
  )
  if (NOT _basics_cargo_result EQUAL 0)
    message(FATAL_ERROR "Failed to build Depos ${BASICS_DEPOS_GIT_BRANCH}:\n${_basics_cargo_stderr}")
  endif()
  _depos_host_executable_suffix(_basics_depos_suffix)
  set(_basics_built_depos "${_basics_depos_target}/release/depos${_basics_depos_suffix}")
  _basics_require_depos_version("${_basics_built_depos}" "${version}")
  _depos_bootstrap_binary_path(_basics_installed_depos)
  set(_basics_built_hash "")
  set(_basics_installed_hash "")
  file(SHA256 "${_basics_built_depos}" _basics_built_hash)
  if (EXISTS "${_basics_installed_depos}")
    file(SHA256 "${_basics_installed_depos}" _basics_installed_hash)
  endif()
  if (NOT _basics_built_hash STREQUAL _basics_installed_hash)
    # Replace by rename so a running or code-signed executable is never
    # rewritten in place.
    get_filename_component(_basics_installed_dir "${_basics_installed_depos}" DIRECTORY)
    file(MAKE_DIRECTORY "${_basics_installed_dir}")
    file(COPY_FILE "${_basics_built_depos}" "${_basics_installed_depos}.tmp")
    file(RENAME "${_basics_installed_depos}.tmp" "${_basics_installed_depos}")
  endif()
endfunction()

# Called once per configure, after .depos.cmake and before the first Depos
# dependency, so the helper resolves the branch build as its project-local
# runtime. Returns the commit it built.
function(basics_require_depos_branch out_commit)
  file(MAKE_DIRECTORY "${DEPOS_BOOTSTRAP_DIR}")
  file(LOCK "${DEPOS_BOOTSTRAP_DIR}/.basics-depos-branch.lock" GUARD FUNCTION TIMEOUT 1800)
  basics_fetch_depos_branch(_basics_depos_source _basics_depos_commit _basics_depos_version)
  set(DEPOS_BOOTSTRAP_VERSION "${_basics_depos_version}" CACHE STRING
    "Depos version on the tracked branch" FORCE)
  # An explicit DEPOS_EXECUTABLE must still be the tracked branch's version.
  if (DEFINED DEPOS_EXECUTABLE AND NOT "${DEPOS_EXECUTABLE}" STREQUAL "")
    _basics_require_depos_version("${DEPOS_EXECUTABLE}" "${_basics_depos_version}")
  else()
    basics_build_depos_branch("${_basics_depos_source}" "${_basics_depos_version}")
  endif()
  message(STATUS
    "Basics Depos: ${BASICS_DEPOS_GIT_BRANCH} ${_basics_depos_commit} (version ${_basics_depos_version}) from ${BASICS_DEPOS_GIT_URL}")
  set(${out_commit} "${_basics_depos_commit}" PARENT_SCOPE)
endfunction()
