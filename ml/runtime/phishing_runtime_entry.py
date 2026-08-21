"""SecureSphere packaged phishing runtime entrypoint."""

import sys

import phishing_detector_v2
import secondary_phishing_verifier


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "Usage: SecureSpherePhishingRuntime.exe <detect|verify> <url>",
            file=sys.stderr,
        )
        return 2

    command = sys.argv[1].strip().lower()
    url = sys.argv[2]

    original_argv = sys.argv

    try:
        sys.argv = [original_argv[0], url]

        if command == "detect":
            return phishing_detector_v2.main()

        if command == "verify":
            return secondary_phishing_verifier.main()

        print(
            f"Unknown command: {command}. Expected detect or verify.",
            file=sys.stderr,
        )
        return 2
    finally:
        sys.argv = original_argv


if __name__ == "__main__":
    raise SystemExit(main())