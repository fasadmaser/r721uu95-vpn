"""Read-only aggregate for a UTC minute and the surrounding minutes."""
import datetime as dt
import subprocess
import sys


def summarize(lines):
    counts = dict(applied=0, sync_failed=0, total=0)
    for line in lines:
        counts["total"] += 1
        counts["applied"] += int(line.startswith("Applied "))
        counts["sync_failed"] += int(line.startswith("Sync failed "))
    return counts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 agent_window.py YYYY-MM-DDTHH:MM (UTC)")
    center = dt.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M")
    def bound(minutes):
        return (center + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:00 UTC")
    result = subprocess.run(["journalctl", "--quiet", "--no-pager", "-o", "cat",
                             "-u", "djalka2.service", "--since", bound(-1),
                             "--until", bound(2)], capture_output=True, text=True)
    if result.returncode or result.stderr.strip():
        sys.exit("Journal unavailable or incomplete")
    print("Agent only (UTC)", bound(-1), bound(2), summarize(result.stdout.splitlines()))
