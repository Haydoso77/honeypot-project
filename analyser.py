import argparse
import json
from datetime import datetime
from pathlib import Path
from collections import Counter, defaultdict


def main():
    parser = argparse.ArgumentParser(description="Analyse honeypot JSON log files")
    parser.add_argument("directory", type=Path, help="Directory containing JSON log files")
    args = parser.parse_args()

    if not args.directory.is_dir():
        parser.error(f"{args.directory} is not a directory")

    events = []

    for file_path in args.directory.glob("cowrie.json*"):
        with file_path.open("r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    grouped_events = group_events_by_session(events)
    ip_activity = collect_ip_activity_by_date(events)
    attack_classification = classify_attack_type(grouped_events)
    credential_counts = collect_credential_counts(events)
    session_depth_funnel = collect_session_depth_funnel(grouped_events)
    inferred_intents = infer_intent_from_attack_classification(attack_classification)
    print(f"Loaded {len(events)} events across {len(grouped_events)} sessions")
    print(f"Found {len(ip_activity)} source IPs seen on more than one date")
    display_ip_activity(ip_activity)
    display_attack_classification(attack_classification)
    display_credential_counts(credential_counts)
    display_session_depth_funnel(session_depth_funnel)
    display_inferred_intents(inferred_intents)


def group_events_by_session(events):
    sessions = defaultdict(list)

    for event in events:
        session_id = event.get("session")
        if session_id is None:
            continue
        sessions[session_id].append(event)

    for session_events in sessions.values():
        session_events.sort(key=lambda event: event.get("timestamp", ""))

    return (sessions)


def collect_ip_activity_by_date(events):
    ip_dates = defaultdict(set)
    ip_connection_counts = defaultdict(int)

    for event in events:
        if event.get("eventid") != "cowrie.session.connect":
            continue

        src_ip = event.get("src_ip")
        timestamp = event.get("timestamp")

        if not src_ip or not timestamp:
            continue

        try:
            event_date = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).date()
        except ValueError:
            continue

        ip_dates[src_ip].add(event_date)
        ip_connection_counts[src_ip] += 1

    return sorted(
        (
            {
                "src_ip": src_ip,
                "unique_days": len(dates),
                "total_connections": ip_connection_counts[src_ip],
                "dates": sorted(dates),
            }
            for src_ip, dates in ip_dates.items()
            if len(dates) > 1
        ),
        key=lambda item: (-item["unique_days"], -item["total_connections"], item["src_ip"]),
    )


def display_ip_activity(ip_activity):
    if not ip_activity:
        print("No source IPs were seen on more than one date.")
        return

    print("\nSource IP activity:")
    for entry in ip_activity:
        dates = ", ".join(date.isoformat() for date in entry["dates"])
        print(
            f"{entry['src_ip']} | unique_days={entry['unique_days']} | total_connections={entry['total_connections']} | dates={dates}"
        )


def classify_attack_type(grouped_events):
    classifications = []

    for session_events in grouped_events.values():
        event_ids = {event.get("eventid") for event in session_events}

        has_direct_tcpip = "cowrie.direct-tcpip.request" in event_ids
        has_file_transfer = any(
            event_id in {
                "cowrie.session.file_download",
                "cowrie.session.file_upload",
                "cowrie.session.file_written",
                "cowrie.open",
            }
            for event_id in event_ids
        )
        command_inputs = [
            event.get("input", "")
            for event in session_events
            if event.get("eventid") == "cowrie.command.input"
        ]
        has_commands_beyond_uname = any(
            command.strip() and not command.strip().startswith("uname")
            for command in command_inputs
        )
        has_login_success = "cowrie.login.success" in event_ids
        has_login_failed = "cowrie.login.failed" in event_ids

        if has_direct_tcpip:
            attack_type = "proxy_abuse"
        elif has_file_transfer:
            attack_type = "dropper_attempt"
        elif has_commands_beyond_uname:
            attack_type = "shell_probe"
        elif has_login_success:
            attack_type = "credential_scan"
        elif has_login_failed:
            attack_type = "failed_auth"
        else:
            attack_type = "no_auth"

        classifications.append(attack_type)

    return classifications


def display_attack_classification(attack_classification):
    if not attack_classification:
        print("No sessions were available for attack classification.")
        return

    attack_counts = Counter(attack_classification)

    print("\nAttack classification summary:")
    for attack_type, count in sorted(
        attack_counts.items(), key=lambda item: (-item[1], item[0])
    ):
        print(f"{attack_type} | sessions={count}")


def collect_credential_counts(events):
    credential_counts = Counter()

    for event in events:
        if event.get("eventid") != "cowrie.login.success":
            continue

        username = event.get("user", event.get("username"))
        password = event.get("pass", event.get("password"))

        if username is None or password is None:
            continue

        credential_counts[(username, password)] += 1

    return credential_counts


def display_credential_counts(credential_counts):
    if not credential_counts:
        print("No successful login credentials were found.")
        return

    print("\nCredential pairs:")
    for index, ((username, password), count) in enumerate(
        credential_counts.most_common(20)
    ):
        marker = "[TOP] " if index == 0 else ""
        print(f"{marker}{username}/{password} | count={count}")


def collect_session_depth_funnel(grouped_events):
    funnel_counts = {
        "connected": len(grouped_events),
        "login_attempted": 0,
        "login_succeeded": 0,
        "commands_executed": 0,
    }

    for session_events in grouped_events.values():
        event_ids = {event.get("eventid") for event in session_events}

        if "cowrie.login.failed" in event_ids or "cowrie.login.success" in event_ids:
            funnel_counts["login_attempted"] += 1

        if "cowrie.login.success" in event_ids:
            funnel_counts["login_succeeded"] += 1

        if "cowrie.command.input" in event_ids:
            funnel_counts["commands_executed"] += 1

    total_sessions = len(grouped_events)
    funnel_rows = []

    for stage_name in (
        "connected",
        "login_attempted",
        "login_succeeded",
        "commands_executed",
    ):
        count = funnel_counts[stage_name]
        percentage = (count / total_sessions * 100) if total_sessions else 0.0
        funnel_rows.append(
            {
                "stage": stage_name,
                "count": count,
                "percentage": percentage,
            }
        )

    return funnel_rows


def display_session_depth_funnel(session_depth_funnel):
    if not session_depth_funnel:
        print("No sessions were available for funnel analysis.")
        return

    print("\nSession depth funnel:")
    for row in session_depth_funnel:
        print(
            f"{row['stage']} | count={row['count']} | percentage={row['percentage']:.1f}%"
        )


def infer_intent_from_attack_classification(attack_classification):
    intent_map = {
        "proxy_abuse": "Botnet relay / proxy tunnelling",
        "dropper_attempt": "Malware deployment",
        "shell_probe": "Automated payload delivery or manual reconnaissance",
        "credential_scan": "Automated credential harvesting",
        "failed_auth": "Failed brute force attempt",
        "no_auth": "Banner grabbing / port scanning",
    }

    return [intent_map.get(attack_type, attack_type) for attack_type in attack_classification]


def display_inferred_intents(inferred_intents):
    if not inferred_intents:
        print("No sessions were available for inferred intent analysis.")
        return

    intent_counts = Counter(inferred_intents)

    print("\nInferred intent summary:")
    for intent_label, count in sorted(
        intent_counts.items(), key=lambda item: (-item[1], item[0])
    ):
        print(f"{intent_label} | sessions={count}")

if __name__ == "__main__":
    main()