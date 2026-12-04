"""Safe `podman image exists` probe for test-collection-time skip gates.

A cold podman on a CI runner can take longer than a short timeout on its first call.
Raising from a module-level skipif turns that into a COLLECTION ERROR that fails the
whole job; here every failure to ask means "the image is not available", so the real
sandbox tests skip instead.
"""
import subprocess

PROBE_TIMEOUT_S = 60


def image_exists(image: str) -> bool:
    try:
        return subprocess.run(["podman", "image", "exists", image],
                              capture_output=True, timeout=PROBE_TIMEOUT_S).returncode == 0
    except (subprocess.TimeoutExpired, subprocess.SubprocessError, OSError):
        return False
