#!/bin/sh
# Stage CPython from a python:*-slim builder so it runs on distroless/cc.
#
# Usage (inside the builder stage of a sub-project Dockerfile):
#   stage-python-runtime.sh <out-dir> <runtime-base-root> <site-dir>...
#
#   <out-dir>            files to copy onto the runtime image (COPY <out>/ /)
#   <runtime-base-root>  a copy of the runtime image's root filesystem
#                        (COPY --from=runtime-base / <root>/); libraries it
#                        already has are not staged, so distroless keeps its
#                        own (scanned, SBOM-listed) copies
#   <site-dir>           directories of installed packages whose native
#                        extensions also need their libraries staged
#
# Why: gcr.io/distroless has no Python 3.14 image, and the sub-projects need
# 3.14 (requires-python). The builder's interpreter is copied with only the
# Debian libraries the interpreter and the extension modules link against.
# The build fails if any library cannot be found, so a missing one shows up
# at build time, not as an ImportError in production.
set -eu

out="${1:?usage: stage-python-runtime.sh <out-dir> <runtime-base-root> <site-dir>...}"
base="${2:?usage: stage-python-runtime.sh <out-dir> <runtime-base-root> <site-dir>...}"
shift 2

pyver="$(python3 -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
mkdir -p "${out}/usr/local/bin" "${out}/usr/local/lib"
cp -a "/usr/local/bin/python${pyver}" "${out}/usr/local/bin/"
ln -sf "python${pyver}" "${out}/usr/local/bin/python3"
ln -sf "python${pyver}" "${out}/usr/local/bin/python"
cp -a /usr/local/lib/libpython* "${out}/usr/local/lib/"
cp -a "/usr/local/lib/python${pyver}" "${out}/usr/local/lib/"

# Not needed at runtime, and tkinter links Tcl/Tk, which the image lacks.
stdlib="${out}/usr/local/lib/python${pyver}"
rm -rf "${stdlib}/ensurepip" "${stdlib}/idlelib" "${stdlib}/tkinter" \
    "${stdlib}/turtledemo" "${stdlib}/test" "${stdlib}/site-packages"
mkdir -p "${stdlib}/site-packages"
rm -f "${stdlib}"/lib-dynload/_tkinter*.so
find "${out}" -name '__pycache__' -type d -prune -exec rm -rf {} +

# Every ELF object we ship: the interpreter, libpython, stdlib extension
# modules and the native extensions of the installed packages.
objects="$(mktemp)"
{
    echo "${out}/usr/local/bin/python${pyver}"
    find "${out}/usr/local/lib" "$@" -type f -name '*.so*'
} >"${objects}"

missing=0
libs="$(mktemp)"
while read -r obj; do
    # ldd prints "soname => /path (addr)" or "soname => not found".
    ldd "${obj}" 2>/dev/null | while read -r soname arrow path _; do
        [ "${arrow}" = "=>" ] || continue
        if [ "${path}" = "not" ]; then
            echo "MISSING ${soname} (needed by ${obj})"
            continue
        fi
        echo "${path}"
    done
done <"${objects}" | sort -u >"${libs}"

while read -r lib; do
    case "${lib}" in
        MISSING*)
            echo "error: ${lib}" >&2
            missing=1
            continue
            ;;
        /lib/* | /usr/lib/*) ;;
        *) continue ;; # libpython, or a wheel's bundled *.libs copy: shipped already
    esac
    name="$(basename "${lib}")"
    # Debian 13 is merged-/usr: /lib is /usr/lib, so normalise on /usr/lib.
    dir="$(dirname "$(readlink -f "${lib}")")"
    if [ -e "${base}${lib}" ] || [ -e "${base}${dir}/${name}" ]; then
        continue # the runtime image already provides it
    fi
    mkdir -p "${out}${dir}"
    cp -L "${lib}" "${out}${dir}/${name}"
    echo "staged ${dir}/${name}"
done <"${libs}"

rm -f "${objects}" "${libs}"
if [ "${missing}" -ne 0 ]; then
    exit 1
fi
