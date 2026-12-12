"""Offline checks for saved SVCB and HTTPS records."""


def evaluate_bytes(data, max_bytes=65536, max_lines=64):
    from .cli import evaluate_bytes as evaluate
    return evaluate(data, max_bytes, max_lines)
