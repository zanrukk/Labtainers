#!/usr/bin/env python3

import subprocess

PCAP_FILE = "/taps/lan.pcap"
DOH_RESOLVER = "cloudflare-dns.com"

# Detection parameters
THRESHOLD = 2.0
MIN_CONSECUTIVE_SHORT_INTERVALS = 3


def extract_doh_connections(pcap_file, resolver):
    """Extract unique TLS connections to the configured DoH resolver."""

    display_filter = (
        'tls.handshake.type == 1 && '
        f'tls.handshake.extensions_server_name == "{resolver}"'
    )

    command = [
        "tshark",
        "-r", pcap_file,
        "-Y", display_filter,
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "tcp.stream"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    # Keep one timestamp per TCP stream.
    connections_by_stream = {}

    for line in result.stdout.splitlines():
        fields = line.split()

        if len(fields) < 2:
            continue

        timestamp = float(fields[0])
        stream_id = fields[1]

        connections_by_stream.setdefault(stream_id, timestamp)

    connections = [
        (timestamp, stream_id)
        for stream_id, timestamp in connections_by_stream.items()
    ]

    return sorted(connections)


def detect_suspicious_activity(connections, threshold):
    """Identify sustained high-frequency DoH connections."""

    print("\n=== DoH Detection Report ===")
    print(f"Resolver: {DOH_RESOLVER}")
    print(f"Threshold: {threshold:.2f} seconds")
    print(
        "Minimum consecutive short intervals:",
        MIN_CONSECUTIVE_SHORT_INTERVALS
    )

    if len(connections) < 2:
        print("\nNot enough connections to calculate intervals.")
        return

    print(f"\nDoH connections detected: {len(connections)}")

    intervals = []

    for i in range(1, len(connections)):
        interval = connections[i][0] - connections[i - 1][0]
        intervals.append(interval)

        print(f"Interval {i}: {interval:.3f} seconds")

    # Find consecutive intervals below the threshold.
    short_run = 0
    suspicious_runs = []

    for interval in intervals:
        if interval < threshold:
            short_run += 1
        else:
            if short_run >= MIN_CONSECUTIVE_SHORT_INTERVALS:
                suspicious_runs.append(short_run)

            short_run = 0

    # Handle a short-interval sequence ending at the last connection.
    if short_run >= MIN_CONSECUTIVE_SHORT_INTERVALS:
        suspicious_runs.append(short_run)

    print("\n=== Detection Result ===")

    if suspicious_runs:
        print("[WARNING] Potentially suspicious DoH activity detected.")

        for run in suspicious_runs:
            print(f"Consecutive short intervals: {run}")
    else:
        print("[INFO] No sustained high-frequency DoH activity detected.")


def main():
    print("Starting DoH traffic analysis...")

    try:
        connections = extract_doh_connections(
            PCAP_FILE,
            DOH_RESOLVER
        )

        detect_suspicious_activity(connections, THRESHOLD)

    except FileNotFoundError:
        print("[ERROR] PCAP file or tshark executable not found.")

    except subprocess.CalledProcessError as error:
        print("[ERROR] tshark failed:")
        print(error.stderr)


if __name__ == "__main__":
    main()
