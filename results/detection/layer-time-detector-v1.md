# Time the detection layer adds per request (detector-v1)

Written by `scripts/time_detection_layer.py`. Never edited by hand.

- Command: `python -m scripts.time_detection_layer --backend-path ../wt-detector-v1`
- Backend commit: `5444b035821155f23fb669d8ba30a803c58db769`
- Research commit: `770f3c1a66ffd9d2fe3cedb04d0c188b9aeb2dda`
- Requests: 8477 from the tuning split, 100 runs per request and stack, medians kept
- Machine: Windows-11-10.0.26200-SP0, Intel64 Family 6 Model 165 Stepping 2, GenuineIntel, 12 CPUs, Python 3.13.15
- Packages: fastapi 0.162.7, starlette 1.10.0, pydantic 2.14.4, sqlalchemy 2.1.8

**Until the answer** is what the person waits for. **Whole request** adds the copy and the hand-over to the queue, which the layer does after the answer is sent.

| Requests | Count | Until the answer: without the layer | added, median | added, 99th pct | Whole request: without the layer | added, median | added, 99th pct |
|---|---|---|---|---|---|---|---|
| All | 8477 | 2.9 µs | 53.5 µs | 59.5 µs | 3.4 µs | 76.5 µs | 123.0 µs |
| JSON body | 4238 | 2.9 µs | 35.5 µs | 37.0 µs | 3.4 µs | 70.4 µs | 73.9 µs |
| no input | 1 | 2.5 µs | 156.8 µs | 156.8 µs | 3.0 µs | 165.0 µs | 165.0 µs |
| query | 4238 | 3.0 µs | 57.0 µs | 59.8 µs | 3.4 µs | 97.1 µs | 130.7 µs |

Copies handed to the queue: 847600 (none dropped: the queue is emptied after every run).
