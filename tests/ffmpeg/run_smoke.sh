#!/usr/bin/env bash

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 FFMPEG_EXECUTABLE [REFERENCE_FFMPEG_EXECUTABLE]" >&2
    exit 2
fi

ffmpeg="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
if [[ ! -x "$ffmpeg" ]]; then
    echo "FFmpeg executable not found: $ffmpeg" >&2
    exit 2
fi

reference_ffmpeg=""
if [[ $# -eq 2 ]]; then
    reference_ffmpeg="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
    if [[ ! -x "$reference_ffmpeg" ]]; then
        echo "Reference FFmpeg executable not found: $reference_ffmpeg" >&2
        exit 2
    fi
fi

test_directory="$(mktemp -d "${TMPDIR:-/tmp}/robotweax-ffmpeg.XXXXXX")"
listener_pid=""
watchdog_pid=""
keep_artifacts="${ROBOTWEAX_FFMPEG_KEEP_ARTIFACTS:-0}"

cleanup() {
    local status=$?
    if [[ -n "$watchdog_pid" ]]; then
        kill "$watchdog_pid" 2>/dev/null || true
        wait "$watchdog_pid" 2>/dev/null || true
    fi
    if [[ -n "$listener_pid" ]]; then
        kill "$listener_pid" 2>/dev/null || true
        wait "$listener_pid" 2>/dev/null || true
    fi
    if [[ "$keep_artifacts" == "1" || $status -ne 0 ]]; then
        echo "FFmpeg smoke artifacts retained at $test_directory" >&2
    else
        rm -rf "$test_directory"
    fi
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$ffmpeg" -version >"$test_directory/ffmpeg-version.log" 2>&1
if [[ -n "$reference_ffmpeg" ]]; then
    "$reference_ffmpeg" -version >"$test_directory/reference-ffmpeg-version.log" 2>&1
    script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    python3 "$script_directory/../srt_provider.py" "$ffmpeg" "$reference_ffmpeg" \
        | tee "$test_directory/srt-providers.log"
fi

fixture="$test_directory/fixture.ts"
expected_payload="$test_directory/expected.m2v"

"$ffmpeg" -nostdin -hide_banner -loglevel error -y \
    -f lavfi -i "testsrc2=size=160x90:rate=25" \
    -t 1.2 -c:v mpeg2video -g 12 -f mpegts "$fixture"
"$ffmpeg" -nostdin -hide_banner -loglevel error -y \
    -i "$fixture" -map 0:v:0 -c copy -f data "$expected_payload"

allocate_port() {
    python3 -c \
        'import socket; value = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); value.bind(("127.0.0.1", 0)); print(value.getsockname()[1]); value.close()'
}

run_transfer() {
    local profile="$1"
    local security_query="$2"
    local sender_role="${3:-caller}"
    local sender_bin="${4:-$ffmpeg}"
    local receiver_bin="${5:-$ffmpeg}"
    local port
    local received="$test_directory/received-$profile.ts"
    local actual_payload="$test_directory/actual-$profile.m2v"
    local listener_log="$test_directory/listener-$profile.log"
    local caller_log="$test_directory/caller-$profile.log"
    local common_query
    local listener_url
    local caller_url

    port="$(allocate_port)"
    common_query="transtype=live&messageapi=1&payload_size=1316&latency=80000&linger=2&timeout=5000000${security_query}"
    listener_url="srt://127.0.0.1:${port}?mode=listener&listen_timeout=5000000&${common_query}"
    caller_url="srt://127.0.0.1:${port}?mode=caller&connect_timeout=3000&${common_query}"

    if [[ "$sender_role" == "caller" ]]; then
        "$receiver_bin" -nostdin -hide_banner -loglevel warning -y \
            -i "$listener_url" -map 0:v:0 -c copy -f mpegts "$received" \
            >"$test_directory/listener-$profile.out" 2>"$listener_log" &
        listener_pid=$!
    elif [[ "$sender_role" == "listener" ]]; then
        "$sender_bin" -nostdin -hide_banner -loglevel warning -re \
            -i "$fixture" -map 0:v:0 -c copy -f mpegts "$listener_url" \
            >"$test_directory/listener-$profile.out" 2>"$listener_log" &
        listener_pid=$!
    else
        echo "unsupported sender role: $sender_role" >&2
        return 2
    fi

    sleep 0.5
    if ! kill -0 "$listener_pid" 2>/dev/null; then
        wait "$listener_pid" || true
        listener_pid=""
        echo "FFmpeg listener exited before the $profile caller started" >&2
        cat "$listener_log" >&2
        return 1
    fi

    local caller_status=0
    if [[ "$sender_role" == "caller" ]]; then
        "$sender_bin" -nostdin -hide_banner -loglevel warning -re \
            -i "$fixture" -map 0:v:0 -c copy -f mpegts "$caller_url" \
            >"$test_directory/caller-$profile.out" 2>"$caller_log" || caller_status=$?
    else
        "$receiver_bin" -nostdin -hide_banner -loglevel warning -y \
            -i "$caller_url" -map 0:v:0 -c copy -f mpegts "$received" \
            >"$test_directory/caller-$profile.out" 2>"$caller_log" || caller_status=$?
    fi

    if [[ $caller_status -ne 0 ]]; then
        echo "FFmpeg $profile caller failed with status $caller_status" >&2
        cat "$caller_log" >&2
        cat "$listener_log" >&2
        return 1
    fi

    (
        trap - INT TERM EXIT
        sleep 15
        kill -TERM "$listener_pid" 2>/dev/null || true
    ) &
    watchdog_pid=$!
    set +e
    wait "$listener_pid"
    local listener_status=$?
    set -e
    listener_pid=""
    kill "$watchdog_pid" 2>/dev/null || true
    wait "$watchdog_pid" 2>/dev/null || true
    watchdog_pid=""

    if [[ $listener_status -ne 0 ]]; then
        echo "FFmpeg $profile listener failed with status $listener_status" >&2
        cat "$listener_log" >&2
        return 1
    fi

    "$ffmpeg" -nostdin -hide_banner -loglevel error -y \
        -i "$received" -map 0:v:0 -c copy -f data "$actual_payload"
    if ! cmp "$expected_payload" "$actual_payload"; then
        echo "FFmpeg $profile elementary stream differs after SRT transfer" >&2
        wc -c "$expected_payload" "$actual_payload" >&2
        cat "$caller_log" >&2
        cat "$listener_log" >&2
        return 1
    fi
    echo "PASS $profile"
}

aes_query="&passphrase=robotweax-ffmpeg-test&pbkeylen=16&enforced_encryption=1"

# Self-interop: Caller sends -> Listener receives, and Listener sends -> Caller receives.
run_transfer unencrypted "" caller
run_transfer aes-ctr "$aes_query" caller
run_transfer unencrypted-listener-sender "" listener
run_transfer aes-ctr-listener-sender "$aes_query" listener

# Optional cross-implementation Caller/Listener symmetry against a reference FFmpeg build.
if [[ -n "$reference_ffmpeg" ]]; then
    run_transfer rw-caller-to-ref-listener-unencrypted "" caller "$ffmpeg" "$reference_ffmpeg"
    run_transfer rw-caller-to-ref-listener-aes-ctr "$aes_query" caller "$ffmpeg" "$reference_ffmpeg"
    run_transfer rw-listener-to-ref-caller-unencrypted "" listener "$ffmpeg" "$reference_ffmpeg"
    run_transfer rw-listener-to-ref-caller-aes-ctr "$aes_query" listener "$ffmpeg" "$reference_ffmpeg"
    run_transfer ref-caller-to-rw-listener-unencrypted "" caller "$reference_ffmpeg" "$ffmpeg"
    run_transfer ref-caller-to-rw-listener-aes-ctr "$aes_query" caller "$reference_ffmpeg" "$ffmpeg"
    run_transfer ref-listener-to-rw-caller-unencrypted "" listener "$reference_ffmpeg" "$ffmpeg"
    run_transfer ref-listener-to-rw-caller-aes-ctr "$aes_query" listener "$reference_ffmpeg" "$ffmpeg"
fi

echo "FFmpeg SRT smoke test passed for unencrypted and AES-CTR profiles in both caller/listener orientations"
