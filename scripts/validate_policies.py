import json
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
        perms = doc.get("permissions")
        if not isinstance(perms, dict):
            print(f"Missing top-level permissions mapping in {wf}", file=sys.stderr)
            return 1
    print("GitHub Actions workflow YAML valid.")

    valid_actions = {"Deny", "Audit", "Warn"}
    valid_not_found_actions = {"Allow", "Deny"}
    for folder in ("policies", "k8s"):
        base = root / folder
        if base.exists():
            for yml in sorted(base.rglob("*.yaml")) + sorted(base.rglob("*.yml")):
                for item in yaml.safe_load_all(yml.read_text(encoding="utf-8")):
                    if item is None:
                        continue
                    kind = item.get("kind") if isinstance(item, dict) else None
                    if not isinstance(item, dict) or not kind:
                        print(f"Invalid Kubernetes manifest in {yml}", file=sys.stderr)
                        return 1
                    api_ver = item.get("apiVersion")
                    if not isinstance(api_ver, str) or not api_ver.strip():
                        print(f"Missing apiVersion in {yml}", file=sys.stderr)
                        return 1
                    meta = item.get("metadata")
                    if isinstance(meta, dict):
                        if not meta.get("name"):
                            print(f"Missing metadata.name in {yml}", file=sys.stderr)
                            return 1
                        if kind == "NetworkPolicy" and not meta.get("namespace"):
                            print(f"Missing metadata.namespace on NetworkPolicy in {yml}", file=sys.stderr)
                            return 1
                    spec = item.get("spec")
                    if kind == "ValidatingAdmissionPolicy":
                        validations = spec.get("validations") if isinstance(spec, dict) else None
                        if not isinstance(validations, list) or not validations:
                            print(f"Missing spec.validations on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                            return 1
                        for rule in validations:
                            expr = rule.get("expression") if isinstance(rule, dict) else None
                            if not isinstance(expr, str) or not expr.strip():
                                print(f"Missing CEL expression in ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                return 1
                        fail_pol = spec.get("failurePolicy")
                        if fail_pol is not None and fail_pol not in {"Fail", "Ignore"}:
                            print(f"Invalid failurePolicy '{fail_pol}' in {yml}", file=sys.stderr)
                            return 1
                        match_c = spec.get("matchConstraints")
                        if match_c is not None:
                            if not isinstance(match_c, dict):
                                print(f"Invalid matchConstraints on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                return 1
                            res_rules = match_c.get("resourceRules")
                            if res_rules is not None:
                                if not isinstance(res_rules, list):
                                    print(f"Invalid resourceRules on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                    return 1
                                for rr in res_rules:
                                    if (
                                        not isinstance(rr, dict)
                                        or not isinstance(rr.get("apiGroups"), list)
                                        or not rr["apiGroups"]
                                        or not isinstance(rr.get("apiVersions"), list)
                                        or not rr["apiVersions"]
                                        or not isinstance(rr.get("resources"), list)
                                        or not rr["resources"]
                                    ):
                                        print(f"Invalid resourceRule entry in {yml}", file=sys.stderr)
                                        return 1
                            for sel_key in ("namespaceSelector", "objectSelector"):
                                sel = match_c.get(sel_key)
                                if sel is not None and not isinstance(sel, dict):
                                    print(f"Invalid {sel_key} on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                    return 1
                        match_conds = spec.get("matchConditions")
                        if match_conds is not None:
                            if not isinstance(match_conds, list):
                                print(f"Invalid matchConditions on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                return 1
                            for cond in match_conds:
                                if (
                                    not isinstance(cond, dict)
                                    or not isinstance(cond.get("name"), str)
                                    or not cond["name"].strip()
                                    or not isinstance(cond.get("expression"), str)
                                    or not cond["expression"].strip()
                                ):
                                    print(f"Invalid matchCondition entry in {yml}", file=sys.stderr)
                                    return 1
                        audit_ann = spec.get("auditAnnotations")
                        if audit_ann is not None:
                            if not isinstance(audit_ann, list):
                                print(f"Invalid auditAnnotations on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                return 1
                            for ann in audit_ann:
                                if (
                                    not isinstance(ann, dict)
                                    or not isinstance(ann.get("key"), str)
                                    or not ann["key"].strip()
                                    or not isinstance(ann.get("valueExpression"), str)
                                    or not ann["valueExpression"].strip()
                                ):
                                    print(f"Invalid auditAnnotation entry in {yml}", file=sys.stderr)
                                    return 1
                        param_kind = spec.get("paramKind")
                        if param_kind is not None:
                            if (
                                not isinstance(param_kind, dict)
                                or not isinstance(param_kind.get("apiVersion"), str)
                                or not param_kind["apiVersion"].strip()
                                or not isinstance(param_kind.get("kind"), str)
                                or not param_kind["kind"].strip()
                            ):
                                print(f"Invalid paramKind on ValidatingAdmissionPolicy in {yml}", file=sys.stderr)
                                return 1
                    if kind == "ValidatingAdmissionPolicyBinding":
                        pol_name = spec.get("policyName") if isinstance(spec, dict) else None
                        if not isinstance(pol_name, str) or not pol_name.strip():
                            print(f"Missing spec.policyName on ValidatingAdmissionPolicyBinding in {yml}", file=sys.stderr)
                            return 1
                        actions = spec.get("validationActions")
                        if actions is not None:
                            if not isinstance(actions, list) or not all(a in valid_actions for a in actions):
                                print(f"Invalid spec.validationActions in {yml}", file=sys.stderr)
                                return 1
                        match_res = spec.get("matchResources")
                        if match_res is not None and not isinstance(match_res, dict):
                            print(f"Invalid spec.matchResources on ValidatingAdmissionPolicyBinding in {yml}", file=sys.stderr)
                            return 1
                        param_ref = spec.get("paramRef")
                        if param_ref is not None:
                            if not isinstance(param_ref, dict):
                                print(f"Invalid spec.paramRef on ValidatingAdmissionPolicyBinding in {yml}", file=sys.stderr)
                                return 1
                            ref_name = param_ref.get("name")
                            if not isinstance(ref_name, str) or not ref_name.strip():
                                print(f"Missing spec.paramRef.name on ValidatingAdmissionPolicyBinding in {yml}", file=sys.stderr)
                                return 1
                            not_found_act = param_ref.get("parameterNotFoundAction")
                            if not_found_act is not None and not_found_act not in valid_not_found_actions:
                                print(f"Invalid spec.paramRef.parameterNotFoundAction '{not_found_act}' in {yml}", file=sys.stderr)
                                return 1
                    if kind == "NetworkPolicy":
                        if not isinstance(spec, dict) or not isinstance(spec.get("podSelector"), dict):
                            print(f"Missing spec.podSelector on NetworkPolicy in {yml}", file=sys.stderr)
                            return 1
                        policy_types = spec.get("policyTypes")
                        if not isinstance(policy_types, list) or not policy_types:
                            print(f"Missing spec.policyTypes on NetworkPolicy in {yml}", file=sys.stderr)
                            return 1
                        if "Egress" in policy_types:
                            if "egress" not in spec or (spec["egress"] is not None and not isinstance(spec["egress"], list)):
                                print(f"Invalid spec.egress on NetworkPolicy in {yml}", file=sys.stderr)
                                return 1
                        if "Ingress" in policy_types:
                            if "ingress" not in spec or (spec["ingress"] is not None and not isinstance(spec["ingress"], list)):
                                print(f"Invalid spec.ingress on NetworkPolicy in {yml}", file=sys.stderr)
                                return 1
    print("Kubernetes policy manifests structurally verified.")

    for sbom_file in sorted(root.rglob("*.cdx.json")):
        data = json.loads(sbom_file.read_text(encoding="utf-8"))
        components = data.get("components") if isinstance(data, dict) else None
        if not isinstance(components, list):
            print(f"Invalid CycloneDX SBOM structure in {sbom_file}", file=sys.stderr)
            return 1
        bom_fmt = data.get("bomFormat")
        if bom_fmt is not None and bom_fmt != "CycloneDX":
            print(f"Unexpected bomFormat '{bom_fmt}' in {sbom_file}", file=sys.stderr)
            return 1
        spec_ver = data.get("specVersion")
        if spec_ver is not None and (not isinstance(spec_ver, str) or not spec_ver.strip()):
            print(f"Invalid specVersion in {sbom_file}", file=sys.stderr)
            return 1
        seen_refs: set[str] = set()
        for comp in components:
            if not isinstance(comp, dict) or not isinstance(comp.get("name"), str) or not comp["name"].strip():
                print(f"SBOM component missing valid name in {sbom_file}", file=sys.stderr)
                return 1
            bom_ref = comp.get("bom-ref")
            if isinstance(bom_ref, str) and bom_ref:
                if bom_ref in seen_refs:
                    print(f"Duplicate bom-ref {bom_ref} in {sbom_file}", file=sys.stderr)
                    return 1
                seen_refs.add(bom_ref)
    print("CycloneDX SBOM files verified.")

    dockerfile = root / "Dockerfile.sample"
    if dockerfile.exists():
        lines = dockerfile.read_text(encoding="utf-8").splitlines()
        user_vals = [
            line.strip().split(None, 1)[1].strip()
            for line in lines
            if line.strip().startswith("USER ") and len(line.strip().split()) >= 2
        ]
        if not user_vals:
            print("Dockerfile.sample missing USER directive", file=sys.stderr)
            return 1
        if user_vals[-1] in {"root", "0"}:
            print(f"Dockerfile.sample final USER is privileged ('{user_vals[-1]}')", file=sys.stderr)
            return 1
        print("Dockerfile.sample non-root USER directive verified.")

    for sh_file in sorted((root / "scripts").glob("*.sh")):
        txt = sh_file.read_text(encoding="utf-8")
        if "set -euo pipefail" not in txt and "set -e" not in txt:
            print(f"Missing strict error mode in {sh_file}", file=sys.stderr)
            return 1
    print("Repository shell scripts verified.")

    atk_script = root / "attack-lab/run-egress-and-falco-sim.sh"
    if atk_script.exists():
        txt = atk_script.read_text(encoding="utf-8")
        if not txt.strip():
            print("Empty attack-lab simulation script", file=sys.stderr)
            return 1
        if "set -euo pipefail" not in txt and "set -e" not in txt:
            print("Missing strict error mode in attack-lab script", file=sys.stderr)
            return 1
        print("Attack-lab simulation script verified.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
