#!/bin/sh
# Browser-impersonating curl wrapper backed by static curl-impersonate (BoringSSL).
# Keeps 100% curl CLI compatibility while applying Chrome TLS/H2 fingerprints.
# Escape hatches: CURL_RAW=1 or /usr/bin/curl; override profile via CURL_IMPERSONATE.

dir=${0%/*}
if [ "$dir" = "$0" ]; then
    dir="."
fi
bin="$dir/curl-impersonate"

if [ "${CURL_RAW:-0}" = "1" ] || [ ! -x "$bin" ]; then
    if [ -x /usr/bin/curl ]; then
        exec /usr/bin/curl "$@"
    fi
    exec "$bin" "$@"
fi

has_impersonate=0
is_meta=0
has_compressed=0
is_non_get=0
has_uir=0
expect=""

for arg in "$@"; do
    if [ -n "$expect" ]; then
        case "$expect" in
            method)
                case "$arg" in
                    GET|get|HEAD|head) ;;
                    *) is_non_get=1 ;;
                esac
                ;;
            header)
                case "$arg" in
                    [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                        has_uir=1
                        ;;
                esac
                ;;
        esac
        expect=""
        continue
    fi

    case "$arg" in
        --impersonate|--impersonate=*)
            has_impersonate=1
            ;;
        -V|--version|-h|--help|-M|--manual)
            is_meta=1
            ;;
        --compressed|--no-compressed)
            has_compressed=1
            ;;
        -X|--request)
            expect="method"
            ;;
        -X*)
            m=${arg#-X}
            case "$m" in
                GET|get|HEAD|head) ;;
                *) is_non_get=1 ;;
            esac
            ;;
        --request=*)
            m=${arg#--request=}
            case "$m" in
                GET|get|HEAD|head) ;;
                *) is_non_get=1 ;;
            esac
            ;;
        -d|-d*|--data|--data=*|--data-raw|--data-raw=*|--data-binary|--data-binary=*|--data-urlencode|--data-urlencode=*|--data-ascii|--data-ascii=*|--json|--json=*|-F|-F*|--form|--form=*|-T|-T*|--upload-file|--upload-file=*)
            is_non_get=1
            ;;
        -H|--header)
            expect="header"
            ;;
        -H*)
            h=${arg#-H}
            case "$h" in
                [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                    has_uir=1
                    ;;
            esac
            ;;
        --header=*)
            h=${arg#--header=}
            case "$h" in
                [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                    has_uir=1
                    ;;
            esac
            ;;
    esac
done

if [ "$has_impersonate" = "1" ] || [ "$is_meta" = "1" ]; then
    exec "$bin" "$@"
fi

profile="${CURL_IMPERSONATE:-chrome154}"

if [ "$has_compressed" = "0" ] && [ "$is_non_get" = "1" ] && [ "$has_uir" = "0" ]; then
    exec "$bin" --compressed --impersonate "$profile" -H "Upgrade-Insecure-Requests:" "$@"
elif [ "$has_compressed" = "0" ]; then
    exec "$bin" --compressed --impersonate "$profile" "$@"
elif [ "$is_non_get" = "1" ] && [ "$has_uir" = "0" ]; then
    exec "$bin" --impersonate "$profile" -H "Upgrade-Insecure-Requests:" "$@"
else
    exec "$bin" --impersonate "$profile" "$@"
fi
