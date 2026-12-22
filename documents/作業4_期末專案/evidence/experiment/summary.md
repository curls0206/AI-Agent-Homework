| Metric | Before (ollama-replacement) | After (ollama-block) |
|---|---|---|
| Runs | 45 | 45 |
| Success rate (verified_fix) | 20/45 (44%) | 29/45 (64%) |
| Mean rounds, all runs | 2.16 | 1.98 |
| Mean rounds, successful runs | 1.40 | 1.45 |
| Mean LLM calls per run | 2.36 | 2.13 |
| Tool success rate (call produced a usable diff) | 89% | 76% |
| Mean wall time per run, s | 419 | 458 |
| Mean wall time, successful runs, s | 278 | 322 |

| Case | Before | After |
|---|---|---|
| aiohttp-23334 | 0/3 | 2/3 |
| aiohttp-69224 | 1/3 | 3/3 |
| cjose-53938 | 0/3 | 0/3 |
| deepdiff-58367 | 3/3 | 3/3 |
| gitpython-22439 | 3/3 | 1/3 |
| h11-43859 | 0/3 | 0/3 |
| idna-3651 | 0/3 | 1/3 |
| jinja2-22195 | 3/3 | 0/3 |
| jinja2-34064 | 2/3 | 3/3 |
| libyang-44673 | 2/3 | 2/3 |
| multipart-53981 | 0/3 | 2/3 |
| pip-1703 | 0/3 | 3/3 |
| setuptools-47273 | 3/3 | 3/3 |
| urllib3-37891 | 3/3 | 3/3 |
| webob-42353 | 0/3 | 3/3 |

before: failed LLM calls by reason: {'no valid changes found in JSON': 12}
before: Oracle rejections by first failing stage: {'candidate.test.0/nonzero_exit': 37, 'candidate.poc/patched_exploit_persists': 23, 'candidate.build.1/nonzero_exit': 6}

after: failed LLM calls by reason: {'anchor_mismatch': 16, 'overlapping_edits': 3, 'invalid_json': 4}
after: Oracle rejections by first failing stage: {'candidate.poc/patched_exploit_persists': 5, 'candidate.test.0/nonzero_exit': 23, 'candidate.patch.build/patch_check_failed': 3, 'candidate.build.1/nonzero_exit': 11}
