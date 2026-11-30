import pathlib
import sys
import yaml


def main() -> int:
    root = pathlib.Path(".")

    workflows = sorted((root / ".github/workflows").glob("*.yml"))
    for wf in workflows:
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not doc.get("jobs"):
            print(f"Invalid workflow structure in {wf}", file=sys.stderr)
            return 1
    print("GitHub Actions workflow YAML valid.")

    atk_script = root / "attack-lab/run-egress-and-falco-sim.sh"
    if atk_script.exists():
        txt = atk_script.read_text(encoding="utf-8")
        if "set -euo pipefail" not in txt and "set -e" not in txt:
            print("Missing strict error mode in attack-lab script", file=sys.stderr)
            return 1
        print("Attack-lab simulation script verified.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
