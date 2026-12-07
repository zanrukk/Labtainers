#!/bin/bash

set -e

# Labtainer individualization replaces TRAFFIC_SEED_VALUE.
TRAFFIC_SEED=${TRAFFIC_SEED:-TRAFFIC_SEED_VALUE}

# Supported scenarios: https, legitimate-doh, suspicious-doh, all
TRAFFIC_SCENARIO=${TRAFFIC_SCENARIO:-all}

DOH_URL="https://cloudflare-dns.com/dns-query"

HTTPS_TARGETS=(
    "https://example.com/"
    "https://example.org/"
    "https://www.wikipedia.org/"
)

DELAY_COUNT=0

random_delay() {
    DELAY_COUNT=$((DELAY_COUNT + 1))

    DELAY=$(printf '%s:%s' "$TRAFFIC_SEED" "$DELAY_COUNT" |
        cksum |
        awk -v min="$1" -v max="$2" '
            {
                fraction = $1 / 4294967295
                printf "%.2f\n", min + fraction * (max - min)
            }')
}

generate_https() {
    echo
    echo "[1] Generating ordinary HTTPS traffic..."

    for i in $(seq 1 8); do
        index=$(( (i - 1) % ${#HTTPS_TARGETS[@]} ))
        TARGET=${HTTPS_TARGETS[$index]}

        echo "HTTPS request $i -> $TARGET"
        curl -4 -sS -o /dev/null "$TARGET"

        random_delay 1 4
        echo "Waiting ${DELAY} seconds..."
        sleep "$DELAY"
    done
}

generate_legitimate_doh() {
    echo
    echo "[2] Generating legitimate DoH traffic..."

    for i in $(seq 1 10); do
        echo "Legitimate DoH request $i"

        curl -4 -sS -o /dev/null \
            --doh-url "$DOH_URL" \
            https://example.com/

        if (( i == 4 || i == 8 )); then
            echo "Short pause..."
            sleep 2
        elif (( i == 5 || i == 9 )); then
            random_delay 0.5 1.5
            echo "Short burst: waiting ${DELAY} seconds..."
            sleep "$DELAY"
        else
            random_delay 3 8
            echo "Waiting ${DELAY} seconds..."
            sleep "$DELAY"
        fi
    done
}

generate_suspicious_doh() {
    echo
    echo "[3] Generating suspicious high-frequency DoH traffic..."

    for i in $(seq 1 20); do
        echo "Suspicious DoH request $i"

        curl -4 -sS -o /dev/null \
            --doh-url "$DOH_URL" \
            https://example.com/

        random_delay 0.5 1.5
        echo "Waiting ${DELAY} seconds..."
        sleep "$DELAY"
    done
}

case "$TRAFFIC_SCENARIO" in
    https|legitimate-doh|suspicious-doh|all)
        ;;
    *)
        echo "[ERROR] Unknown traffic scenario: $TRAFFIC_SCENARIO" >&2
        echo "Valid scenarios: https, legitimate-doh, suspicious-doh, all" >&2
        exit 2
        ;;
esac

echo "=================================="
echo " DoH Detection Lab - Traffic Test"
echo "=================================="
echo "Traffic seed: $TRAFFIC_SEED"
echo "Traffic scenario: $TRAFFIC_SCENARIO"

case "$TRAFFIC_SCENARIO" in
    https)
        generate_https
        ;;
    legitimate-doh)
        generate_legitimate_doh
        ;;
    suspicious-doh)
        generate_suspicious_doh
        ;;
    all)
        generate_https
        generate_legitimate_doh
        generate_suspicious_doh
        ;;
esac

echo
echo "=================================="
echo " Traffic generation completed."
echo "=================================="
