# Benchmark methodology

`security-guard benchmark --root <path> --iterations 3` measures offline standard-scan wall time in one warm Node.js process and records Node version, OS/architecture, iteration count, and raw milliseconds. It does not measure vulnerability recall, precision, scanner coverage, or security quality.

Before publishing performance results, record the commit, exact corpus checksum, file count and bytes by type, exclusions, hardware, filesystem, cold/warm cache state, Node version, external scanners, network mode, commands, and every raw measurement. Report median and dispersion without deleting inconvenient runs. Never invent results; the repository intentionally contains no benchmark numbers until the suite is executed on a named corpus.

Security accuracy benchmarks additionally require licensed vulnerable and secure fixtures, ground-truth labels, rule versions, handling of ambiguous cases, and documented false-positive/false-negative definitions.
