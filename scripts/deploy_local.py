"""Lab 10 local deployment stage: build, start, and verify service listeners."""
import subprocess
import time
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def main():
    if not (ROOT / ".env.rita").is_file():
        raise SystemExit("Configure the ignored .env.rita on this local agent before deployment")
    command = ["docker", "compose", "-f", "compose.rita.yml"]
    subprocess.run(command + ["up", "-d", "--build"], cwd=ROOT, check=True)
    for port in (15001, 15002, 15003):
        for attempt in range(20):
            try:
                with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2) as response:
                    assert response.status == 200
                print(f"Service on port {port}: metrics reachable")
                break
            except OSError:
                if attempt == 19:
                    raise
                time.sleep(1)
    subprocess.run(command + ["ps"], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
