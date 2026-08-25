"""SecureSphere packaged phishing runtime entrypoint."""

import sys

import phishing_detector_v2
import phishing_pipeline_v1
import secondary_phishing_verifier
import phishing_fusion_detector_v1
import phishing_stage1_gate_v1

def main() -> int:
    if len(sys.argv) != 3:
        print(
            "Usage: SecureSpherePhishingRuntime.exe "
            "<detect|fusion|stage1|verify|pipeline> <url>",
            file=sys.stderr,
        )
        return 2

    command = sys.argv[1].strip().lower()
    url = sys.argv[2]

    original_argv = sys.argv

    try:
        # Existing detector/verifier main() functions
        # expect the URL as argv[1].
        sys.argv = [
            original_argv[0],
            url,
        ]

        # -------------------------------------------------
        # Legacy/stabilized RF V2 Stage-1
        # -------------------------------------------------

        if command == "detect":
            return phishing_detector_v2.main()

        # -------------------------------------------------
        # Existing privacy-aware Stage-2 verifier
        # -------------------------------------------------
        if command == "fusion":
            return phishing_fusion_detector_v1.main()
        if command == "stage1":
            return phishing_stage1_gate_v1.main()
        if command == "verify":
            return secondary_phishing_verifier.main()

        # -------------------------------------------------
        # New complete phishing pipeline:
        #
        # local feed
        # → RF V2 + BiLSTM V1
        # → Fusion V1
        # → Stage 2 when required
        # → Allow / Warn / Block
        # -------------------------------------------------

        if command == "pipeline":
            return phishing_pipeline_v1.main()

        print(
            f"Unknown command: {command}. "
            "Expected detect, fusion, stage1, verify, or pipeline.",
            file=sys.stderr,
        )

        return 2

    finally:
        sys.argv = original_argv


if __name__ == "__main__":
    raise SystemExit(
        main()
    )