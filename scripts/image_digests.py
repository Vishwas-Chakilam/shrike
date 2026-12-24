"""Compare the images pinned in shrike/toolspecs.py with their registries. Exit code 1 means a newer one exists.

Run it from the project folder: python -m scripts.image_digests"""

import subprocess
import sys

from shrike.toolspecs import TOOL_IMAGES


def main() -> int:
    newer = False
    for image in sorted(TOOL_IMAGES):
        name, _, pinned = image.partition("@")
        current = subprocess.run(["docker", "buildx", "imagetools", "inspect", name, "--format",
                                  "{{.Manifest.Digest}}"], capture_output=True, text=True, check=True).stdout.strip()
        newer |= current != pinned
        print(f"{name}: " + ("up to date" if current == pinned else f"{pinned} -> {current}"))
    return int(newer)


if __name__ == "__main__":
    sys.exit(main())
