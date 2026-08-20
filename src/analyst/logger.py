"""Project logger. File handling is best-effort; stdout always works."""

import logging
import os
import sys
from pathlib import Path

LOG_DIR = Path(os.getenv("LOG_DIR", "logs"))
FORMAT = "[%(asctime)s] %(levelname)-8s %(name)s:%(lineno)d - %(message)s"

handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]

# A container running as a non-root user, or a read-only filesystem, may not
# allow writing here. A logger that raises on import takes the whole
# application down with it, so the file handler is optional.
try:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    handlers.append(logging.FileHandler(LOG_DIR / "analyst.log"))
except OSError:
    pass

logging.basicConfig(level=logging.INFO, format=FORMAT, handlers=handlers)

# These libraries are extremely chatty at INFO and drown the pipeline's output.
for noisy in ("sentence_transformers", "transformers", "httpx", "urllib3", "qdrant_client"):
    logging.getLogger(noisy).setLevel(logging.WARNING)

logger = logging.getLogger("analyst")
