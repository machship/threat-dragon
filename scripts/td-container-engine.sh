#!/usr/bin/env bash

# Resolve the OCI container engine (docker or podman) for local maintainer
# scripts, so a contributor can run the container-based checks without Docker
# Desktop.
#
# Honours $TD_CONTAINER_ENGINE when set (e.g. TD_CONTAINER_ENGINE=podman),
# otherwise prefers docker and falls back to podman. Prints the chosen engine
# command on stdout and returns 0 on success, or returns non-zero when no
# usable engine is available.
td_container_engine() {
    for _td_engine in ${TD_CONTAINER_ENGINE:-docker podman}; do
        command -v "$_td_engine" >/dev/null 2>&1 || continue
        "$_td_engine" info >/dev/null 2>&1 || continue
        printf '%s\n' "$_td_engine"
        return 0
    done

    return 1
}
