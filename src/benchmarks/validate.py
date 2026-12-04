"""Run the test suites and benchmark without network access."""

import subprocess
import sys
from time import perf_counter


def main() -> None:
    start = perf_counter()
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], check=True)
    subprocess.run([sys.executable, "-m", "benchmarks.run_bench", *sys.argv[1:]], check=True)
    print(f"Tests and benchmark completed in {perf_counter() - start:.3f} s.")


if __name__ == "__main__":
    main()
