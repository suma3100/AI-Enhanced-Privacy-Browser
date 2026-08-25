from __future__ import annotations

from pathlib import Path

import onnx
import torch
from torch import nn

from bilstm_model_v1 import PhishingBiLSTMV1
from dl_url_utils import load_vocabulary


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

PYTORCH_MODEL_PATH = (
    MODEL_DIR
    / "phishing_bilstm_v1.pt"
)

VOCABULARY_PATH = (
    MODEL_DIR
    / "char_vocabulary_v1.json"
)

ONNX_MODEL_PATH = (
    MODEL_DIR
    / "phishing_bilstm_v1.onnx"
)


class ExportableBiLSTMV1(nn.Module):
    """
    Deployment-only representation of the trained BiLSTM.

    SecureSphere performs URL inference one URL at a time.

    Therefore the ONNX model receives an unpadded sequence:

        [1, actual_url_length]

    instead of:

        [batch, 256] + lengths

    This removes pack_padded_sequence from the ONNX graph while
    preserving the trained Embedding, BiLSTM, Dense and Output weights.
    """

    def __init__(
        self,
        trained_model: PhishingBiLSTMV1,
    ) -> None:
        super().__init__()

        self.embedding = trained_model.embedding
        self.bilstm = trained_model.bilstm
        self.dense = trained_model.dense
        self.activation = trained_model.activation
        self.output = trained_model.output

    def forward(
        self,
        sequence: torch.Tensor,
    ) -> torch.Tensor:
        embedded = self.embedding(
            sequence
        )

        _, (hidden, _) = self.bilstm(
            embedded
        )

        forward_hidden = hidden[-2]
        backward_hidden = hidden[-1]

        combined = torch.cat(
            (
                forward_hidden,
                backward_hidden,
            ),
            dim=1,
        )

        dense_output = self.dense(
            combined
        )

        dense_output = self.activation(
            dense_output
        )

        logits = self.output(
            dense_output
        )

        return logits.squeeze(1)


def main() -> None:
    print("=" * 70)
    print(
        "SecureSphere BiLSTM V1 "
        "- ONNX Deployment Export"
    )
    print("=" * 70)

    vocabulary, max_length = (
        load_vocabulary(
            VOCABULARY_PATH
        )
    )

    checkpoint = torch.load(
        PYTORCH_MODEL_PATH,
        map_location="cpu",
        weights_only=False,
    )

    trained_model = PhishingBiLSTMV1(
        vocabulary_size=int(
            checkpoint["vocabulary_size"]
        ),
        embedding_dim=int(
            checkpoint["embedding_dim"]
        ),
        hidden_size=int(
            checkpoint["hidden_size"]
        ),
        dense_size=int(
            checkpoint["dense_size"]
        ),
        dropout=float(
            checkpoint["dropout"]
        ),
    )

    trained_model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    trained_model.eval()

    deployment_model = (
        ExportableBiLSTMV1(
            trained_model
        )
    )

    deployment_model.eval()

    print()
    print(
        f"Vocabulary size: "
        f"{len(vocabulary)}"
    )

    print(
        f"Maximum source URL length: "
        f"{max_length}"
    )

    print(
        f"Checkpoint epoch: "
        f"{checkpoint['best_epoch']}"
    )

    # Runtime deployment is one URL at a time.
    #
    # The sequence dimension is dynamic,
    # but batch size remains fixed at 1.
    example_sequence = torch.full(
        (1, 64),
        fill_value=2,
        dtype=torch.long,
    )

    print()
    print(
        "Deployment input shape: "
        "[1, variable_sequence_length]"
    )

    print()
    print("Exporting...")

    torch.onnx.export(
        deployment_model,
        example_sequence,
        ONNX_MODEL_PATH,

        input_names=[
            "sequence",
        ],

        output_names=[
            "logit",
        ],

        dynamic_axes={
            "sequence": {
                1: "sequence_length",
            },
        },

        opset_version=18,
        dynamo=False,
    )

    print()
    print(
        "Running ONNX structural validation..."
    )

    model = onnx.load(
        ONNX_MODEL_PATH
    )

    onnx.checker.check_model(
        model
    )

    print(
        "ONNX structural validation: PASSED"
    )

    size_mb = (
        ONNX_MODEL_PATH.stat().st_size
        / (1024 * 1024)
    )

    print()
    print("=" * 70)
    print("EXPORT COMPLETE")
    print("=" * 70)

    print(
        f"ONNX model size: "
        f"{size_mb:.3f} MB"
    )

    print()
    print("Saved:")
    print(ONNX_MODEL_PATH)


if __name__ == "__main__":
    main()