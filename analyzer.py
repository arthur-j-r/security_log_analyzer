import re
from collections import Counter
from datetime import datetime, timedelta
from collections import defaultdict

def read_logs(path):
    try:
        with open(path, 'r', encoding='utf-8') as file:
            return file.readlines()
    except FileNotFoundError:
        print(f"Error: The file at {path} was not found.")
        return None
    except PermissionError:
        print(f"Error: Permission denied when trying to read the file at {path}.")
        return None
def parser(line):
    dict_parsed = {}
    match_status = re.search(r"\b(Accepted|Failed)\s+password\b", line)
    match_ip = re.search(r"(?<![\d.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![\d.])", line)
    match_user = re.search(r"\bfor\s+(?:invalid user\s+)?(\S+)\s+from\b", line)
    match_date = re.search(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?:0?[1-9]|[12][0-9]|3[01])\s+(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\b", line)
    match_port = re.search(r"\bport\s+([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(?=\s|$)", line)
    if all([match_status, match_ip, match_user, match_date, match_port]):
        port = int(match_port.group(1))
        dict_parsed["status"] = match_status.group(1)
        dict_parsed["ip"] = match_ip.group()
        dict_parsed["user"] = match_user.group(1)
        dict_parsed["date"] = match_date.group()
        dict_parsed["port"] = port
        return dict_parsed
def parser_logs(lines):
    parsed_logs = []
    for line in lines:
        parsed_line = parser(line)
        if parsed_line:
            parsed_logs.append(parsed_line)
    return parsed_logs
def analyze_logs(parsed_logs):
    total_logs = len(parsed_logs)
    accepted_logs = sum(1 for log in parsed_logs if log["status"] == "Accepted")
    failed_logs = sum(1 for log in parsed_logs if log["status"] == "Failed")
    failed_ips = [log["ip"] for log in parsed_logs if log["status"] == "Failed"]
    failed_ip_counts = Counter(failed_ips)
    return {
        "total": total_logs,
        "accepted": accepted_logs,
        "failed": failed_logs,
        "failed_ip_counts": {
            ip: count for ip, count in failed_ip_counts.items()
        }
    }
def detect_brute_force(parsed_logs, threshold=5, window_seconds=60):
    failed_attempts = defaultdict(list)
    for log in parsed_logs:
        if log["status"] == "Failed":
            timestamp = datetime.strptime(log["date"] + " 2026", "%b %d %H:%M:%S %Y")
            failed_attempts[log["ip"]].append(timestamp)
    alerts = []
    for ip, timestamps in failed_attempts.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window_start = timestamps[i]
            window_end = window_start + timedelta(seconds=window_seconds)
            count = sum(1 for t in timestamps if window_start <= t <= window_end)
            if count >= threshold:
                alerts.append((ip, [t.strftime("%b %d %H:%M:%S") for t in timestamps if window_start <= t <= window_end]))
                break
    return alerts



detected_brute_force = detect_brute_force(parser_logs(read_logs("logs/auth.log")))
print("Detected brute force attempts:")
for ip, timestamps in detected_brute_force:
    print(f"IP: {ip}, Timestamps: {timestamps}")