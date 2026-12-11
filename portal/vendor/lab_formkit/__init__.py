"""lab_formkit: このラボ専用の架空の入力整形部品（実在の OSS ではありません）。"""
import unicodedata

__version__ = "2.0.1"
COMPONENT_NAME = "lab_formkit"
COMPONENT_TYPE = "oss"


def normalize_username(value) -> str:
    if not isinstance(value, str):
        return ""
    return unicodedata.normalize("NFKC", value).strip().lower()[:64]
