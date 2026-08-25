from __future__ import annotations

import torch
from torch import nn


class PhishingBiLSTMV1(nn.Module):
    """
    SecureSphere Deep Learning V1.

    Character-level Bidirectional LSTM classifier.

    Input:
        Encoded raw URL character sequence.

    Output:
        Single phishing logit.

    During training:
        BCEWithLogitsLoss converts the logit into a probability
        internally.

    During inference:
        sigmoid(logit) -> phishing probability.
    """

    def __init__(
        self,
        vocabulary_size: int,
        embedding_dim: int = 64,
        hidden_size: int = 64,
        dense_size: int = 32,
        dropout: float = 0.30,
        padding_index: int = 0,
    ) -> None:
        super().__init__()

        self.vocabulary_size = vocabulary_size
        self.embedding_dim = embedding_dim
        self.hidden_size = hidden_size
        self.dense_size = dense_size

        self.embedding = nn.Embedding(
            num_embeddings=vocabulary_size,
            embedding_dim=embedding_dim,
            padding_idx=padding_index,
        )

        self.bilstm = nn.LSTM(
            input_size=embedding_dim,
            hidden_size=hidden_size,
            num_layers=1,
            batch_first=True,
            bidirectional=True,
        )

        self.dropout = nn.Dropout(dropout)

        # Bidirectional LSTM gives:
        # hidden_size forward
        # +
        # hidden_size backward
        #
        # Therefore input = hidden_size * 2.
        self.dense = nn.Linear(
            hidden_size * 2,
            dense_size,
        )

        self.activation = nn.ReLU()

        self.output = nn.Linear(
            dense_size,
            1,
        )

    def forward(
        self,
        sequences: torch.Tensor,
        lengths: torch.Tensor,
    ) -> torch.Tensor:
        embedded = self.embedding(sequences)

        packed = nn.utils.rnn.pack_padded_sequence(
            embedded,
            lengths.cpu(),
            batch_first=True,
            enforce_sorted=False,
        )

        _, (hidden, _) = self.bilstm(packed)

        # hidden shape:
        #
        # [2, batch_size, hidden_size]
        #
        # hidden[0] = final forward state
        # hidden[1] = final backward state

        forward_hidden = hidden[-2]
        backward_hidden = hidden[-1]

        combined = torch.cat(
            (
                forward_hidden,
                backward_hidden,
            ),
            dim=1,
        )

        combined = self.dropout(combined)

        dense_output = self.dense(combined)
        dense_output = self.activation(dense_output)
        dense_output = self.dropout(dense_output)

        logits = self.output(dense_output)

        # Return:
        #
        # [batch_size]
        #
        # instead of [batch_size, 1]
        return logits.squeeze(1)


def count_trainable_parameters(
    model: nn.Module,
) -> int:
    return sum(
        parameter.numel()
        for parameter in model.parameters()
        if parameter.requires_grad
    )