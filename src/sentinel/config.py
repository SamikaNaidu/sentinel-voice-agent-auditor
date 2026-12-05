import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentinel.db")
MAX_SEGMENTS = int(os.getenv("MAX_SEGMENTS", "2000"))
MAX_TEXT_CHARS = int(os.getenv("MAX_TEXT_CHARS", "200000"))
