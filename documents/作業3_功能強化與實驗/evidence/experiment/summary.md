| Metric | Before (ollama-replacement) | After (ollama-block) |
|---|---|---|
| Runs | 15 | 15 |
| Success rate (verified_fix) | 8/15 (53%) | 13/15 (87%) |
| Mean rounds, all runs | 2.00 | 1.33 |
| Mean rounds, successful runs | 1.25 | 1.08 |
| Mean LLM calls per run | 2.00 | 1.33 |
| Tool success rate (call produced a usable diff) | 100% | 95% |
| Mean wall time per run, s | 100 | 67 |
| Mean wall time, successful runs, s | 55 | 44 |

| Case | Before | After |
|---|---|---|
| deepdiff-58367 | 3/3 | 3/3 |
| idna-3651 | 1/3 | 1/3 |
| pip-1703 | 1/3 | 3/3 |
| urllib3-37891 | 3/3 | 3/3 |
| webob-42353 | 0/3 | 3/3 |

before: failed LLM calls by reason: none
before: Oracle rejections by first failing stage: {'candidate.test.0/nonzero_exit': 10, 'candidate.poc/patched_exploit_persists': 6}

after: failed LLM calls by reason: {'overlapping_edits': 1}
after: Oracle rejections by first failing stage: {'candidate.test.0/nonzero_exit': 5}
