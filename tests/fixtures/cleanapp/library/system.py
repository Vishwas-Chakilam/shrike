"""Runs one fixed program with an argument list and without a shell."""

import subprocess


def today():
    done = subprocess.run(["date", "-u", "+%Y-%m-%d"], capture_output=True, text=True, timeout=5, check=True)
    return done.stdout.strip()
