#!/usr/bin/env python3
"""Generate or check the repository's source-based CycloneDX SBOM."""

import argparse
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
SBOM = ROOT / "sbom.cdx.json"
NPM_VERSION = "11.21.3"
NPM_DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
REQUIREMENT = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)")
PINNED_VERSION = re.compile(r"==\s*([a-zA-Z0-9][a-zA-Z0-9.!+_-]*)")
DOCKER_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def npm_bom():
    manifest = read_json(ROOT / "package.json")
    locked = read_json(ROOT / "package-lock.json")["packages"][""]
    if any(manifest.get(field, {}) != locked.get(field, {}) for field in NPM_DEPENDENCY_FIELDS):
        raise ValueError("package.json dependencies differ from package-lock.json. Refresh the npm lockfile.")

    version = subprocess.check_output(["npm", "--version"], cwd=ROOT, text=True).strip()
    if version != NPM_VERSION:
        raise ValueError(f"Use npm {NPM_VERSION} to generate the SBOM. Found npm {version}.")

    # The virtual tree comes from the lockfile. npm does not install packages or run their scripts.
    output = subprocess.check_output(
        [
            "npm", "sbom", "--package-lock-only", "--sbom-format=cyclonedx", "--sbom-type=application",
            "--include=dev", "--include=optional", "--include=peer",
        ],
        cwd=ROOT,
    )
    bom = json.loads(output)
    del bom["serialNumber"]
    del bom["metadata"]["timestamp"]
    # npm uses the checkout directory name for the root component.
    bom["metadata"]["component"]["name"] = manifest["name"]
    return bom


def python_components():
    components = {}
    requirements = [ROOT / "requirements.txt"]
    for directory in ("docker", "harnesses"):
        requirements.extend(sorted((ROOT / directory).rglob("requirements.txt")))
    for path in requirements:
        source = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            declaration = re.split(r"\s+#", line.strip(), maxsplit=1)[0]
            if not declaration or declaration.startswith("#"):
                continue
            match = REQUIREMENT.fullmatch(declaration)
            if not match or (match[2] and match[2][0] not in "@;=<>!~("):
                raise ValueError(f"Unsupported requirement at {source}:{number}: {declaration}")
            name = re.sub(r"[-_.]+", "-", match[1]).lower()
            purl = f"pkg:pypi/{quote(name)}"
            component = {"type": "library", "name": name, "properties": []}
            if match[2].startswith("@"):
                source_url = match[2].removeprefix("@").strip()
                ref = f"python:{name}:{source_url}"
                if source_url.startswith("git+https://") and not any(char.isspace() for char in source_url):
                    component["externalReferences"] = [{"type": "vcs", "url": source_url.removeprefix("git+")}]
            else:
                pin = PINNED_VERSION.fullmatch(match[2].partition(";")[0].strip())
                if pin:
                    component["version"] = pin[1]
                    purl += f"@{quote(pin[1], safe='')}"
                component["purl"] = purl
                ref = purl
            component["bom-ref"] = ref
            components.setdefault(ref, component)["properties"].append(
                {"name": "adversarial-testing:declared-requirement", "value": f"{source}: {declaration}"}
            )
    return list(components.values())


def container_components():
    components = {}
    for path in sorted((ROOT / "docker").rglob("Dockerfile*")):
        if not path.is_file():
            continue
        stages = {"scratch"}
        for line in path.read_text(encoding="utf-8").splitlines():
            if not re.match(r"^\s*FROM\s", line, re.IGNORECASE):
                continue
            match = DOCKER_FROM.fullmatch(line)
            if not match or "$" in match[1]:
                raise ValueError(f"Unsupported base image declaration in {path.relative_to(ROOT)}: {line.strip()}")
            image, alias = match.groups()
            if image.lower() not in stages:
                ref = f"container:{image}"
                components.setdefault(ref, {"bom-ref": ref, "type": "container", "name": image, "properties": []})[
                    "properties"
                ].append({"name": "adversarial-testing:dockerfile", "value": path.relative_to(ROOT).as_posix()})
            if alias:
                stages.add(alias.lower())
    return list(components.values())


def generate():
    bom = npm_bom()
    declared = python_components() + container_components()
    project = bom["metadata"]["component"]["bom-ref"]
    root_deps = next(dependency for dependency in bom["dependencies"] if dependency["ref"] == project)
    root_deps["dependsOn"] = sorted(root_deps.get("dependsOn", []) + [entry["bom-ref"] for entry in declared])
    bom["components"] = sorted(bom["components"] + declared, key=lambda entry: entry["bom-ref"])
    bom["dependencies"].sort(key=lambda entry: entry["ref"])
    for dependency in bom["dependencies"]:
        if "dependsOn" in dependency:
            dependency["dependsOn"].sort()
    bom["compositions"] = [{"aggregate": "incomplete", "assemblies": [project]}]
    return json.dumps(bom, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed SBOM is missing or stale")
    args = parser.parse_args()
    try:
        expected = generate()
        if args.check:
            if not SBOM.is_file() or SBOM.read_text(encoding="utf-8") != expected:
                parser.exit(1, "sbom.cdx.json is missing or stale. Run python3 scripts/generate_sbom.py and commit it.\n")
        else:
            SBOM.write_text(expected, encoding="utf-8", newline="\n")
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Could not generate SBOM: {error}\n")


if __name__ == "__main__":
    main()
