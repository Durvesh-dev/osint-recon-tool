import logging
import os

from concurrent_log_handler import ConcurrentRotatingFileHandler

OUTPUT_DIR = "output/reports/"
WORDLIST_PATH = "wordlists/subdomains.txt"
LOG_DIR = "output/logs"
LOG_FILE = os.path.join(LOG_DIR, "osint.log")

PERMUTATION_PREFIXES = [
    "dev",
    "staging",
    "admin",
    "api",
    "test",
    "beta",
    "internal",
    "portal",
    "secure",
    "auth",
]

COMMON_SCAN_PORTS = [
    20,
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1433,
    3306,
    3389,
    8080,
]


def setup_logging() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    root_logger = logging.getLogger()
    if root_logger.handlers:
        return

    root_logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s")

    file_handler = ConcurrentRotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=3)
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)


def get_logger(name: str) -> logging.Logger:
    setup_logging()
    return logging.getLogger(name)
