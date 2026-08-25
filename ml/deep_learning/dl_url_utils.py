from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Iterable


PAD_TOKEN = "<PAD>"
UNK_TOKEN = "<UNK>"

PAD_INDEX = 0
UNK_INDEX = 1

DEFAULT_MAX_URL_LENGTH = 256


def clean_url(url: object) -> str:
    """
    Minimal preprocessing for the character-level model.

    We intentionally preserve:
    - uppercase/lowercase
    - punctuation
    - digits
    - query parameters
    - encoded characters

    because these may contain useful phishing signals.
    """
    if url is None:
        return ""

    return str(url).strip()


def build_char_vocabulary(
    urls: Iterable[object],
) -> dict[str, int]:
    """
    Build vocabulary using TRAINING URLs only.

    PAD = 0
    UNK = 1
    Remaining characters are assigned deterministic indices.
    """
    counter: Counter[str] = Counter()

    for url in urls:
        cleaned = clean_url(url)
        counter.update(cleaned)

    vocabulary: dict[str, int] = {
        PAD_TOKEN: PAD_INDEX,
        UNK_TOKEN: UNK_INDEX,
    }

    # Deterministic ordering:
    # most frequent characters first,
    # character itself used to break ties.
    characters = sorted(
        counter.items(),
        key=lambda item: (-item[1], item[0]),
    )

    for character, _ in characters:
        if character not in vocabulary:
            vocabulary[character] = len(vocabulary)

    return vocabulary


def truncate_url(
    url: str,
    max_length: int = DEFAULT_MAX_URL_LENGTH,
) -> str:
    """
    Preserve both the beginning and end of very long URLs.

    Beginning:
        scheme + hostname + early path

    End:
        later path/query/token information

    Example for max_length=256:
        first 128 chars + last 128 chars
    """
    if len(url) <= max_length:
        return url

    head_length = max_length // 2
    tail_length = max_length - head_length

    return url[:head_length] + url[-tail_length:]


def encode_url(
    url: object,
    vocabulary: dict[str, int],
    max_length: int = DEFAULT_MAX_URL_LENGTH,
) -> tuple[list[int], int]:
    """
    Convert a raw URL into a fixed-length integer sequence.

    Returns:
        encoded:
            padded list of exactly max_length integers

        sequence_length:
            number of real URL characters before padding
    """
    cleaned = clean_url(url)
    cleaned = truncate_url(cleaned, max_length=max_length)

    encoded = [
        vocabulary.get(character, UNK_INDEX)
        for character in cleaned
    ]

    sequence_length = len(encoded)

    if sequence_length < max_length:
        encoded.extend(
            [PAD_INDEX] * (max_length - sequence_length)
        )

    return encoded, sequence_length


def save_vocabulary(
    vocabulary: dict[str, int],
    output_path: str | Path,
    max_length: int = DEFAULT_MAX_URL_LENGTH,
) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "version": "dl-v1",
        "type": "character_vocabulary",
        "pad_token": PAD_TOKEN,
        "pad_index": PAD_INDEX,
        "unk_token": UNK_TOKEN,
        "unk_index": UNK_INDEX,
        "max_url_length": max_length,
        "truncation_strategy": "head_tail",
        "vocabulary_size": len(vocabulary),
        "vocabulary": vocabulary,
    }

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            payload,
            file,
            ensure_ascii=False,
            indent=2,
        )


def load_vocabulary(
    input_path: str | Path,
) -> tuple[dict[str, int], int]:
    input_path = Path(input_path)

    with input_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        payload = json.load(file)

    vocabulary = {
        str(character): int(index)
        for character, index
        in payload["vocabulary"].items()
    }

    max_length = int(
        payload.get(
            "max_url_length",
            DEFAULT_MAX_URL_LENGTH,
        )
    )

    return vocabulary, max_length