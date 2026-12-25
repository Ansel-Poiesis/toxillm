## Summary

- What does this PR change and why?

## Verification

- [ ] `python -B -X utf8 -m unittest discover -s tests -v` passes
- [ ] `python -B -X utf8 -m pytest tests/test_pytest_plugin_live.py --strict-markers -v` passes
- [ ] Added or updated regression tests for new fault rules / protocol behavior
- [ ] Confirmed no API keys, local filesystem paths, or `.runtime/` artifacts are committed
