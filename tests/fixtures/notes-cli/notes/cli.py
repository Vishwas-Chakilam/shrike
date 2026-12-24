import argparse
import sys

NOTES = ["Water the plants", "Return the library book", "Book the train"]


def main():
    parser = argparse.ArgumentParser(prog="notes", description="Print one of your notes.")
    parser.add_argument("number", nargs="?", help="number of the note, starting at 1")
    parser.add_argument("--list", action="store_true", help="print all notes")
    parser.add_argument("--version", action="version", version="notes 1.0.0")
    options = parser.parse_args()
    if options.list:
        for number, note in enumerate(NOTES, 1):
            print(f"{number}. {note}")
        return 0
    if options.number is None:
        print("notes: give the number of a note, or --list", file=sys.stderr)
        return 2
    # Anything that is not a number ends in a traceback here.
    number = int(options.number)
    if not 1 <= number <= len(NOTES):
        print(f"notes: there is no note {number}", file=sys.stderr)
        return 1
    print(NOTES[number - 1])
    return 0
