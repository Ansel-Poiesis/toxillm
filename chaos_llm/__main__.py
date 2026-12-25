"""Backward-compatible CLI entry forwarding ``python -m chaos_llm`` to ``toxillm``."""
from toxillm.cli import app

if __name__ == "__main__":
    app()
