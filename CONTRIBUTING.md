# Contributing to ToxiLLM

Contributions — bug reports, guardrail drill scenarios, protocol compatibility fixes, and new semantic betrayal fault injectors — are welcome.

## Local Development Setup

```bash
git clone https://github.com/Ansel-Poiesis/toxillm.git
cd toxillm
pip install -e ".[dev]"
```

Run the full test suite and `pytest` plugin gate:

```bash
python -B -X utf8 -m unittest discover -s tests -v
python -B -X utf8 -m pytest tests/test_pytest_plugin_live.py --strict-markers -v
```

To also execute optional official SDK end-to-end tests (`openai`, `anthropic`, `mcp`):

```bash
pip install openai anthropic mcp
python -B -X utf8 -m unittest discover -s tests -v
```

## Authoring a New Fault Injector

1. Subclass `BaseFault` from `toxillm.faults.base`.
2. Define a strict Pydantic parameter schema subclassing `StrictFaultParams` (`extra="forbid"`) so typos fail fast during `toxillm validate`.
3. Provide `FaultMetadata` specifying `fault_type`, `title`, `category`, `supported_stages`, `description`, and `supports_streaming_semantics`.
4. Always clone incoming payloads with `clone_payload()` before mutating, and return accurate `before_excerpt` / `after_excerpt` strings so inline Diff highlighting works in both HTML reports and `/_toxi/ui`.
5. Keep injectors stateless (use the passed `rng: random.Random` for determinism so seeded runs are 100% reproducible).

### Publishing as an External Plugin

You can ship domain-specific faults in a separate package without modifying ToxiLLM core:

```toml
[project.entry-points."toxillm.faults"]
my_domain_fault = "my_pkg.faults:MyDomainFault"
```

Once installed in the same Python environment, `toxillm list-faults`, `toxillm validate`, and `toxillm proxy` discover it automatically.

## Pull Request Checklist

- Every new fault or protocol fix includes deterministic regression tests under `tests/`.
- Keep `toxillm/__init__.py` and `toxillm/cli.py` lazy-imported so CLI startup remains fast.
- Do not commit API keys, local filesystem paths, or `.runtime/` artifacts.
