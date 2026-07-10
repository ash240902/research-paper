"""
Forensic Metadata Correlation Demo
==================================
The paper's Section 3 claims that once a session ends, "fragmented,
unindexed packets drift outward" and become permanently unrecoverable.
In real network forensics this is not quite true: investigators don't
recover deleted plaintext content, but they DO routinely correlate
fragmented, timestamped METADATA (flow records, DNS logs, auth logs,
proxy logs) across multiple independent sources to reconstruct a
session's existence, timing, and participants — even when the
application-layer payload is gone forever.

This demo builds a small synthetic set of log fragments from different
"sources" (a firewall NetFlow-style log, a DNS resolver log, and a VPN
auth log) and correlates them using only public, standard techniques:
time-window joining and shared identifiers (IP address, session ID
fragments). It does not include any code for evading detection, only
for performing it.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass
class LogEvent:
    """A single log line from one forensic data source."""
    source: str          # which system produced this record
    timestamp: datetime  # when the event was recorded
    ip: str              # IP address involved
    detail: str          # free-text description
    session_hint: str = ""  # partial/obfuscated session identifier, if any


def make_synthetic_logs() -> list[LogEvent]:
    """
    Build three independent, incomplete logs that, individually, tell you
    almost nothing — but together bound a real event in time.

    This mirrors reality: no single system captures "the whole session."
    A VPN gateway knows who authenticated and when. A DNS resolver knows
    what domains were looked up. A firewall/NetFlow collector knows which
    IP pairs exchanged traffic and roughly how much. None of them recorded
    plaintext content, but their timestamps and identifiers overlap.
    """
    base = datetime(2026, 3, 14, 4, 12, 0)

    vpn_auth_log = [
        LogEvent("vpn_auth", base, "203.0.113.9", "VPN auth success user=contractor-42"),
    ]

    dns_log = [
        LogEvent("dns_resolver", base + timedelta(seconds=20),
                  "203.0.113.9", "query relay-node-7.example-anon.net"),
        LogEvent("dns_resolver", base + timedelta(seconds=95),
                  "203.0.113.9", "query relay-node-7.example-anon.net"),
    ]

    netflow_log = [
        LogEvent("netflow", base + timedelta(seconds=22),
                  "203.0.113.9", "flow to 198.51.100.44 bytes=118422 proto=UDP"),
        LogEvent("netflow", base + timedelta(seconds=200),
                  "203.0.113.9", "flow to 198.51.100.44 bytes=54010 proto=UDP"),
        LogEvent("netflow", base + timedelta(minutes=10),
                  "203.0.113.9", "flow ended, session torn down"),
    ]

    # A completely unrelated event to prove the correlator doesn't just
    # lump everything together by IP alone.
    noise = [
        LogEvent("netflow", base + timedelta(hours=6),
                  "203.0.113.9", "flow to 93.184.216.34 bytes=800 proto=TCP"),
    ]

    return vpn_auth_log + dns_log + netflow_log + noise


def correlate_by_time_and_ip(
    events: list[LogEvent],
    window: timedelta = timedelta(minutes=15),
) -> list[list[LogEvent]]:
    """
    Group events into candidate "sessions" using two public, standard
    forensic heuristics:

    1. Shared IP address — events touching the same host are more likely
       related than events touching different hosts.
    2. Time-window proximity — events close together in time (within
       `window`) are grouped; a 6-hour gap almost certainly means a
       different, unrelated session even if the IP matches.

    This is a simplified version of what SIEM tools (Splunk, Elastic
    Security, etc.) do at scale with far more signals (ports, protocols,
    process trees, geolocation). The point of the demo is the PRINCIPLE:
    ephemeral application data can be gone, while metadata correlation
    still narrows down when something happened and who was likely
    involved.
    """
    # Sort chronologically so we can do a simple single-pass grouping.
    events_sorted = sorted(events, key=lambda e: e.timestamp)

    groups: list[list[LogEvent]] = []
    for event in events_sorted:
        placed = False
        for group in groups:
            same_ip = any(e.ip == event.ip for e in group)
            within_window = any(
                abs((event.timestamp - e.timestamp)) <= window for e in group
            )
            if same_ip and within_window:
                group.append(event)
                placed = True
                break
        if not placed:
            groups.append([event])
    return groups


def summarize_group(group: list[LogEvent]) -> str:
    sources = sorted(set(e.source for e in group))
    start = min(e.timestamp for e in group)
    end = max(e.timestamp for e in group)
    ips = sorted(set(e.ip for e in group))
    return (
        f"Candidate session: {start} -> {end} "
        f"| IPs involved: {ips} "
        f"| corroborated by {len(sources)} independent source(s): {sources}"
    )


def demo() -> None:
    print("=== Forensic Metadata Correlation Demo ===\n")
    events = make_synthetic_logs()

    print(f"Loaded {len(events)} raw log fragments from 3 independent sources.")
    print("None of these logs, alone, contain a full transaction record.\n")

    groups = correlate_by_time_and_ip(events)

    print(f"Correlation produced {len(groups)} candidate session group(s):\n")
    for i, group in enumerate(groups, start=1):
        print(f"Group {i}: {summarize_group(group)}")
        for e in sorted(group, key=lambda x: x.timestamp):
            print(f"    [{e.timestamp}] ({e.source}) {e.detail}")
        print()

    print(
        "Takeaway: even though no system logged full session content, "
        "cross-referencing independent metadata sources by time and IP "
        "reconstructs a strong circumstantial timeline of one real event, "
        "and correctly separates it from the unrelated 6-hours-later flow."
    )


if __name__ == "__main__":
    demo()
