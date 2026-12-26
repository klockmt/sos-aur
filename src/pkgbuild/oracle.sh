# Sources a PKGBUILD the way makepkg does and prints what it would act on, as
# NUL-separated records: name, number of values, values. Test only: this runs
# the file, so it is for the tests' own snippets or a throwaway container.
#   bash --norc --noprofile oracle.sh PKGBUILD
MAKEPKG_LIBRARY=/usr/share/makepkg
CARCH=x86_64
shopt -s extglob
for _lib in "$MAKEPKG_LIBRARY"/*.sh; do
    source "$_lib"
done

show() {
    local -n values=$1
    printf '%s\0%s\0' "$1" "${#values[@]}"
    local value
    for value in "${values[@]}"; do
        printf '%s\0' "$value"
    done
}

# makepkg's own unset before it sources.
unset pkgname "${pkgbuild_schema_strings[@]}" "${pkgbuild_schema_arrays[@]}"
startdir=$(cd "$(dirname "$1")" && pwd)
cd "$startdir" || exit 1
exec 3>&1
source_safe "$startdir/${1##*/}" >/dev/null 2>&1
exec >&3
printf 'sourced\0%s\0' 0
for _name in url validpgpkeys; do
    show "$_name"
done
for _suffix in '' "_$CARCH"; do
    show "source$_suffix"
    for _algorithm in md5 sha1 sha224 sha256 sha384 sha512 b2 ck; do
        show "${_algorithm}sums$_suffix"
    done
done
