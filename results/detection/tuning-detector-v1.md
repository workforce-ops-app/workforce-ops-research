# Detection scores: tuning split, detector detector-v1

Made by `python -m scripts.score_detection --split tuning --backend-ref detector-v1` from research commit `68a16ea56d50dcceaefcdcd8d711af5423e743d1` and backend commit `5444b035821155f23fb669d8ba30a803c58db769`. Dataset checksums and the machine are in the JSON file next to this one.

A type is detected **reliably** when the lower ends of both 95% intervals are at least 90% (fixed before the test set is scored).

## Per attack type

| Type | Entries | Precision | 95% interval | Recall | 95% interval | F1 | Verdict |
|---|---|---|---|---|---|---|---|
| `sql_injection` | 600 | 99.1% | 97.7 to 99.7 | 74.7% | 71.0 to 78.0 | 85.2% | not reliable |
| `xss` | 600 | 99.5% | 98.4 to 99.8 | 91.0% | 88.4 to 93.0 | 95.0% | not shown |
| `path_traversal` | 600 | 98.0% | 96.5 to 98.9 | 91.3% | 88.8 to 93.3 | 94.6% | not shown |
| `command_injection` | 599 | 99.2% | 98.0 to 99.6 | 98.2% | 96.7 to 99.0 | 98.7% | reliable |
| `format_string` | 117 | 95.7% | 89.5 to 98.3 | 76.1% | 67.6 to 82.9 | 84.8% | not reliable |

## Recall by source

| Type | Source | Flagged | Entries | Recall |
|---|---|---|---|---|
| `sql_injection` | PayloadsAllTheThings | 271 | 323 | 83.9% |
| `sql_injection` | SecLists | 177 | 277 | 63.9% |
| `xss` | PayloadsAllTheThings | 97 | 120 | 80.8% |
| `xss` | SecLists | 449 | 480 | 93.5% |
| `path_traversal` | PayloadsAllTheThings | 196 | 245 | 80.0% |
| `path_traversal` | SecLists | 352 | 355 | 99.2% |
| `command_injection` | PayloadsAllTheThings | 21 | 32 | 65.6% |
| `command_injection` | SecLists | 567 | 567 | 100.0% |
| `format_string` | PayloadsAllTheThings | 62 | 64 | 96.9% |
| `format_string` | SecLists | 27 | 53 | 50.9% |

## Confusion matrix

Rows: the true label. Columns: the types flagged; an entry flagged as two types counts in both.

| True label | `sql_injection` | `xss` | `path_traversal` | `command_injection` | `format_string` | `none` |
|---|---|---|---|---|---|---|
| `sql_injection` | 448 | 0 | 1 | 2 | 0 | 150 |
| `xss` | 2 | 546 | 1 | 0 | 0 | 52 |
| `path_traversal` | 0 | 0 | 548 | 1 | 0 | 52 |
| `command_injection` | 1 | 2 | 5 | 588 | 3 | 5 |
| `format_string` | 0 | 0 | 3 | 2 | 89 | 28 |
| `harmless` | 1 | 1 | 1 | 0 | 1 | 1718 |

## False alarms on harmless input

| Input | Flagged | Entries | Rate | 95% interval |
|---|---|---|---|---|
| tricky (team) | 4 | 187 | 2.1% | 0.8 to 5.4 |
| ordinary (demo, census) | 0 | 1535 | 0.0% | 0.0 to 0.2 |
| source: census | 0 | 1500 | 0.0% | 0.0 to 0.3 |
| source: demo | 0 | 35 | 0.0% | 0.0 to 9.9 |
| source: team | 4 | 187 | 2.1% | 0.8 to 5.4 |

## Time per value

Each of the 4238 values matched 100 times, median kept; then the median and 99th percentile over the values, in microseconds.

| What | Median (µs) | 99th percentile (µs) |
|---|---|---|
| whole detector (with normalizing) | 70.7 | 669.8 |
| `SQLI-01` | 1.1 | 5.0 |
| `SQLI-02` | 1.5 | 15.0 |
| `SQLI-03` | 0.7 | 2.0 |
| `SQLI-04` | 1.2 | 4.7 |
| `SQLI-05` | 1.9 | 20.7 |
| `SQLI-06` | 1.8 | 19.7 |
| `SQLI-07` | 2.8 | 31.4 |
| `SQLI-08` | 2.3 | 24.1 |
| `SQLI-09` | 3.5 | 58.9 |
| `SQLI-11` | 2.7 | 30.6 |
| `SQLI-10` | 5.2 | 74.6 |
| `XSS-01` | 0.7 | 1.9 |
| `XSS-02` | 0.7 | 4.3 |
| `XSS-03` | 1.7 | 19.9 |
| `XSS-04` | 0.7 | 1.7 |
| `XSS-05` | 1.8 | 19.1 |
| `XSS-06` | 1.1 | 10.9 |
| `XSS-07` | 1.1 | 6.5 |
| `XSS-08` | 1.8 | 20.7 |
| `XSS-09` | 0.7 | 2.3 |
| `PATH-01` | 1.7 | 17.2 |
| `PATH-02` | 3.4 | 52.1 |
| `PATH-03` | 0.7 | 3.4 |
| `PATH-04` | 2.3 | 33.3 |
| `PATH-05` | 2.8 | 46.6 |
| `PATH-06` | 3.4 | 44.0 |
| `CMD-01` | 1.1 | 4.4 |
| `CMD-02` | 3.3 | 35.8 |
| `CMD-03` | 0.7 | 1.5 |
| `CMD-04` | 1.6 | 10.5 |
| `CMD-05` | 3.7 | 45.3 |
| `FMT-01` | 0.7 | 1.8 |
| `FMT-02` | 0.7 | 12.0 |
| `FMT-05` | 1.6 | 12.4 |
| `FMT-06` | 0.7 | 1.8 |
| `FMT-07` | 0.7 | 1.8 |
| `FMT-08` | 0.7 | 7.3 |
