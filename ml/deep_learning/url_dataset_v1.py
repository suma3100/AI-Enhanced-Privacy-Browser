from __future__ import annotations

import torch
from torch.utils.data import Dataset

from dl_url_utils import (
    DEFAULT_MAX_URL_LENGTH,
    encode_url,
)


class URLPhishingDatasetV1(Dataset):
    """
    PyTorch dataset for SecureSphere DL V1.

    Each item contains:

        encoded URL
        real sequence length
        phishing label

    Labels:
        0 = legitimate
        1 = phishing
    """

    def __init__(
        self,
        urls,
        labels,
        vocabulary: dict[str, int],
        max_length: int = DEFAULT_MAX_URL_LENGTH,
    ) -> None:
        if len(urls) != len(labels):
            raise ValueError(
                "URL and label counts do not match."
            )

        self.urls = list(urls)
        self.labels = [
            int(label)
            for label in labels
        ]

        self.vocabulary = vocabulary
        self.max_length = max_length

    def __len__(self) -> int:
        return len(self.urls)

    def __getitem__(
        self,
        index: int,
    ):
        encoded, sequence_length = encode_url(
            self.urls[index],
            self.vocabulary,
            max_length=self.max_length,
        )

        sequence_tensor = torch.tensor(
            encoded,
            dtype=torch.long,
        )

        length_tensor = torch.tensor(
            sequence_length,
            dtype=torch.long,
        )

        label_tensor = torch.tensor(
            self.labels[index],
            dtype=torch.float32,
        )

        return {
            "sequence": sequence_tensor,
            "length": length_tensor,
            "label": label_tensor,
        }