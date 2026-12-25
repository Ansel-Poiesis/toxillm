"""Backward-compatible shim forwarding ``chaos_llm`` to ``toxillm``."""
from toxillm import *  # noqa: F401, F403
from toxillm import __version__  # noqa: F401
