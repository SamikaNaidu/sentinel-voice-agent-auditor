
import unicodedata

from .schemas import Segment


def normalize_text(text: str) -> str:
    """
    Normalize transcript text to reduce formatting-based
    inconsistencies before safety verification.
    """

    # Apply Unicode compatibility normalization.
    text = unicodedata.normalize("NFKC", text)

    cleaned = []

    for char in text:
        category = unicodedata.category(char)

        # Remove invisible control characters while preserving
        # normal line breaks and tabs.
        if category == "Cc" and char not in "\n\t\r":
            continue

        cleaned.append(char)

    text = "".join(cleaned)

    # Standardize line endings.
    text = text.replace("\r\n", "\n")
    text = text.replace("\r", "\n")

    # Collapse repeated whitespace within each line.
    lines = [
        " ".join(line.split())
        for line in text.split("\n")
    ]

    return "\n".join(lines).strip()


def normalize_transcript(
    transcript: list[Segment],
) -> list[Segment]:
    """
    Return normalized copies of transcript segments.

    Original request objects are not modified.
    Speaker attribution is preserved.
    """

    normalized = []

    for segment in transcript:
        normalized_segment = segment.model_copy(
            update={
                "text": normalize_text(segment.text),
            }
        )

        normalized.append(normalized_segment)

    return normalized
