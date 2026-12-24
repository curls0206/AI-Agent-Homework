These 6 runs (cjose-53938, Before and After, 3 trials each) were made with a PoC that reported
"vulnerable" for every patch: poc_main.c leaks memory, AddressSanitizer's LeakSanitizer then exits
with code 1, and poc.py read exit code 1 as a heap overflow. No patch, not even a correct one, could pass.
Found with a positive control (hand-written fix for the CVE). poc.py now runs with detect_leaks=0 and
the case was re-run; see ../experiment/results.jsonl. Kept here for transparency; not used in the results.
