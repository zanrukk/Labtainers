#!/bin/bash

set -e

# Reproducible traffic generation
TRAFFIC_SEED=${TRAFFIC_SEED:-2832418}

DOH_URL="https://cloudflare-dns.com/dns-query"

HTTPS_TARGETS=(
    "https://example.com/"
    "https://example.org/"
    "https://www.wikipedia.org/"
)

# Generate deterministic, varying delays from the traffic seed.
DELAY_COUNT=0

random_delay() {
    DELAY_COUNT=$((DELAY_COUNT + 1))

    DELAY=$(awk -v min="$1" -v max="$2" \
        -v seed="$TRAFFIC_SEED" -v count="$DELAY_COUNT" \
        'BEGIN {
            x = (seed + count * 1103515245) % 2147483647
            fraction = x / 2147483647
            printf "%.2f\n", min + fraction * (max - min)
        }')
}
echo "=================================="
echo " DoH Detection Lab - Traffic Test"
echo "=================================="
echo "Traffic seed: $TRAFFIC_SEED"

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

echo
echo "=================================="
echo " Traffic generation completed."
echo "=================================="
