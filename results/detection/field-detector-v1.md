# Detection scores: field split, detector detector-v1

Made by `python -m scripts.score_detection --split field --backend-ref detector-v1` from research commit `c566679676b741981fa6c5e8995c01877f7ae37b-dirty` and backend commit `5444b035821155f23fb669d8ba30a803c58db769`. Dataset checksums and the machine are in the JSON file next to this one.

A type is detected **reliably** when the lower ends of both 95% intervals are at least 90% (fixed before the test set is scored).

## Per attack type

| Type | Entries | Precision | 95% interval | Recall | 95% interval | F1 | Verdict |
|---|---|---|---|---|---|---|---|
| `sql_injection` | 1000 | 99.9% | 99.4 to 100.0 | 94.8% | 93.2 to 96.0 | 97.3% | reliable |
| `xss` | 0 | n/a | n/a | n/a | n/a | n/a | not reliable |
| `path_traversal` | 0 | 0.0% | 0.0 to 2.1 | n/a | n/a | 0.0% | not reliable |
| `command_injection` | 243 | 97.8% | 88.7 to 99.6 | 18.5% | 14.1 to 23.9 | 31.1% | not reliable |
| `format_string` | 1000 | 100.0% | 99.3 to 100.0 | 56.6% | 53.5 to 59.6 | 72.3% | not reliable |

## Recall by source

| Type | Source | Flagged | Entries | Recall |
|---|---|---|---|---|
| `sql_injection` | sqlmap | 891 | 923 | 96.5% |
| `sql_injection` | zap | 57 | 77 | 74.0% |
| `command_injection` | zap | 45 | 243 | 18.5% |
| `format_string` | zap | 566 | 1000 | 56.6% |

## Confusion matrix

Rows: the true label. Columns: the types flagged; an entry flagged as two types counts in both.

| True label | `sql_injection` | `xss` | `path_traversal` | `command_injection` | `format_string` | `none` |
|---|---|---|---|---|---|---|
| `sql_injection` | 948 | 0 | 0 | 0 | 0 | 52 |
| `xss` | 0 | 0 | 0 | 0 | 0 | 0 |
| `path_traversal` | 0 | 0 | 0 | 0 | 0 | 0 |
| `command_injection` | 0 | 0 | 182 | 45 | 0 | 61 |
| `format_string` | 1 | 0 | 0 | 1 | 566 | 432 |
| `harmless` | 0 | 0 | 0 | 0 | 0 | 45 |

## False alarms on harmless input

| Input | Flagged | Entries | Rate | 95% interval |
|---|---|---|---|---|
| tricky (team) | 0 | 0 | n/a | n/a |
| ordinary (demo, census) | 0 | 0 | n/a | n/a |
| source: walkthrough | 0 | 45 | 0.0% | 0.0 to 7.9 |

## Time per value

Each of the 2288 values matched 100 times, median kept; then the median and 99th percentile over the values, in microseconds.

| What | Median (µs) | 99th percentile (µs) |
|---|---|---|
| whole detector (with normalizing) | 90.3 | 853.0 |
| `SQLI-01` | 1.3 | 10.5 |
| `SQLI-02` | 1.7 | 21.6 |
| `SQLI-03` | 0.7 | 2.5 |
| `SQLI-04` | 1.3 | 7.3 |
| `SQLI-05` | 2.3 | 27.9 |
| `SQLI-06` | 2.2 | 26.8 |
| `SQLI-07` | 3.1 | 39.8 |
| `SQLI-08` | 2.7 | 46.8 |
| `SQLI-09` | 4.1 | 33.9 |
| `SQLI-11` | 3.1 | 40.0 |
| `SQLI-10` | 6.8 | 97.4 |
| `XSS-01` | 0.7 | 1.3 |
| `XSS-02` | 0.7 | 2.2 |
| `XSS-03` | 2.1 | 22.9 |
| `XSS-04` | 0.7 | 1.3 |
| `XSS-05` | 2.0 | 23.2 |
| `XSS-06` | 1.6 | 12.7 |
| `XSS-07` | 1.4 | 12.1 |
| `XSS-08` | 2.2 | 30.4 |
| `XSS-09` | 0.7 | 1.3 |
| `PATH-01` | 2.0 | 20.5 |
| `PATH-02` | 4.1 | 64.1 |
| `PATH-03` | 0.7 | 1.3 |
| `PATH-04` | 3.5 | 38.9 |
| `PATH-05` | 4.3 | 56.4 |
| `PATH-06` | 4.4 | 65.3 |
| `CMD-01` | 1.1 | 11.6 |
| `CMD-02` | 3.6 | 52.4 |
| `CMD-03` | 0.7 | 1.3 |
| `CMD-04` | 1.7 | 12.7 |
| `CMD-05` | 4.7 | 64.6 |
| `FMT-01` | 0.8 | 1.7 |
| `FMT-02` | 0.7 | 1.4 |
| `FMT-05` | 1.7 | 13.6 |
| `FMT-06` | 0.8 | 1.6 |
| `FMT-07` | 0.8 | 6.3 |
| `FMT-08` | 0.7 | 1.5 |
