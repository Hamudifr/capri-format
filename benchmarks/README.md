# Benchmarks

Reproducible mini-benchmark, synthetic labelled set:

```bash
python3 benchmarks/bench.py
# records=100 queries=10 recall@3=10/10
# avg returned body chars per query=111 (file is 7262 chars)
# avg query time=0.65 ms
```

Larger measured numbers from a real agent knowledge base, with
denominators: [../BENCHMARK.md](../BENCHMARK.md).
