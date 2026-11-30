# Detection scores: test split, detector detector-v1

Made by `python -m scripts.score_detection --split test --backend-ref detector-v1` from research commit `68a16ea56d50dcceaefcdcd8d711af5423e743d1` and backend commit `5444b035821155f23fb669d8ba30a803c58db769`. Dataset checksums and the machine are in the JSON file next to this one.

A type is detected **reliably** when the lower ends of both 95% intervals are at least 90% (fixed before the test set is scored).

## Per attack type

| Type | Entries | Precision | 95% interval | Recall | 95% interval | F1 | Verdict |
|---|---|---|---|---|---|---|---|
| `sql_injection` | 400 | 97.8% | 95.5 to 98.9 | 77.0% | 72.6 to 80.9 | 86.2% | not reliable |
| `xss` | 400 | 100.0% | 98.9 to 100.0 | 89.2% | 85.8 to 91.9 | 94.3% | not reliable |
| `path_traversal` | 400 | 98.4% | 96.5 to 99.3 | 90.5% | 87.2 to 93.0 | 94.3% | not shown |
| `command_injection` | 401 | 99.5% | 98.2 to 99.9 | 97.5% | 95.5 to 98.6 | 98.5% | reliable |
| `format_string` | 84 | 91.0% | 81.8 to 95.8 | 72.6% | 62.3 to 81.0 | 80.8% | not reliable |

## Recall by source

| Type | Source | Flagged | Entries | Recall |
|---|---|---|---|---|
| `sql_injection` | PayloadsAllTheThings | 198 | 216 | 91.7% |
| `sql_injection` | SecLists | 110 | 184 | 59.8% |
| `xss` | PayloadsAllTheThings | 56 | 80 | 70.0% |
| `xss` | SecLists | 301 | 320 | 94.1% |
| `path_traversal` | PayloadsAllTheThings | 127 | 164 | 77.4% |
| `path_traversal` | SecLists | 235 | 236 | 99.6% |
| `command_injection` | PayloadsAllTheThings | 12 | 22 | 54.5% |
| `command_injection` | SecLists | 379 | 379 | 100.0% |
| `format_string` | PayloadsAllTheThings | 43 | 43 | 100.0% |
| `format_string` | SecLists | 18 | 41 | 43.9% |

## Confusion matrix

Rows: the true label. Columns: the types flagged; an entry flagged as two types counts in both.

| True label | `sql_injection` | `xss` | `path_traversal` | `command_injection` | `format_string` | `none` |
|---|---|---|---|---|---|---|
| `sql_injection` | 308 | 0 | 0 | 1 | 0 | 92 |
| `xss` | 5 | 357 | 0 | 0 | 2 | 41 |
| `path_traversal` | 0 | 0 | 362 | 0 | 0 | 38 |
| `command_injection` | 1 | 0 | 3 | 391 | 4 | 8 |
| `format_string` | 1 | 0 | 3 | 1 | 61 | 22 |
| `harmless` | 0 | 0 | 0 | 0 | 0 | 1147 |

## False alarms on harmless input

| Input | Flagged | Entries | Rate | 95% interval |
|---|---|---|---|---|
| tricky (team) | 0 | 124 | 0.0% | 0.0 to 3.0 |
| ordinary (demo, census) | 0 | 1023 | 0.0% | 0.0 to 0.4 |
| source: census | 0 | 1000 | 0.0% | 0.0 to 0.4 |
| source: demo | 0 | 23 | 0.0% | 0.0 to 14.3 |
| source: team | 0 | 124 | 0.0% | 0.0 to 3.0 |

## Time per value

Each of the 2832 values matched 100 times, median kept; then the median and 99th percentile over the values, in microseconds.

| What | Median (µs) | 99th percentile (µs) |
|---|---|---|
| whole detector (with normalizing) | 67.2 | 694.3 |
| `SQLI-01` | 1.2 | 5.5 |
| `SQLI-02` | 1.8 | 18.7 |
| `SQLI-03` | 0.7 | 2.6 |
| `SQLI-04` | 1.2 | 6.5 |
| `SQLI-05` | 2.3 | 24.2 |
| `SQLI-06` | 2.3 | 24.9 |
| `SQLI-07` | 3.1 | 32.4 |
| `SQLI-08` | 2.7 | 25.0 |
| `SQLI-09` | 3.7 | 45.0 |
| `SQLI-11` | 3.1 | 26.7 |
| `SQLI-10` | 6.0 | 68.8 |
| `XSS-01` | 0.7 | 2.1 |
| `XSS-02` | 0.7 | 5.3 |
| `XSS-03` | 2.1 | 17.7 |
| `XSS-04` | 0.7 | 2.0 |
| `XSS-05` | 2.2 | 18.8 |
| `XSS-06` | 1.2 | 13.4 |
| `XSS-07` | 1.5 | 8.8 |
| `XSS-08` | 2.3 | 23.6 |
| `XSS-09` | 0.7 | 3.1 |
| `PATH-01` | 2.2 | 15.2 |
| `PATH-02` | 3.9 | 54.8 |
| `PATH-03` | 0.7 | 3.6 |
| `PATH-04` | 2.9 | 29.9 |
| `PATH-05` | 3.2 | 44.7 |
| `PATH-06` | 3.9 | 44.6 |
| `CMD-01` | 1.1 | 4.1 |
| `CMD-02` | 3.5 | 39.5 |
| `CMD-03` | 0.7 | 2.4 |
| `CMD-04` | 2.1 | 10.2 |
| `CMD-05` | 4.1 | 42.2 |
| `FMT-01` | 0.7 | 2.7 |
| `FMT-02` | 0.7 | 12.6 |
| `FMT-05` | 2.2 | 12.1 |
| `FMT-06` | 0.7 | 2.2 |
| `FMT-07` | 0.7 | 2.8 |
| `FMT-08` | 0.7 | 7.9 |
