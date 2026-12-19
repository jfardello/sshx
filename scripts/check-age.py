"""Run age acceptance checks from a checkout, including the independent module."""

import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CONSUMER = ROOT / "tests/agestore-consumer"
SSHX = "github.com/jfardello/sshx"
AGE = SSHX + "/agestore"
ENV = dict(os.environ, GOWORK="off")


def boundary(directory, pattern):
    output = subprocess.check_output(
        ["go", "list", "-mod=readonly", "-deps", "-test", pattern],
        cwd=directory, env=ENV, text=True,
    )
    packages = {line.split()[0] for line in output.splitlines()}
    if AGE not in packages:
        raise SystemExit("Missing public agestore import")
    for pkg in sorted(packages):
        if pkg in (AGE, AGE + ".test", AGE + "_test") or pkg.startswith(AGE + "/"):
            continue
        if pkg == SSHX or pkg.startswith(SSHX + "/") or pkg in {
            "github.com/spf13/cobra", "github.com/spf13/pflag", "golang.org/x/crypto/ssh/agent",
        }:
            raise SystemExit(f"Unexpected age dependency in {directory.name}: {pkg}")


def tests(directory, packages, required, pattern=".", **env):
    # A successful go test exit alone includes skipped and unmatched tests.
    cmd = ["go", "test", "-mod=readonly", "-race", "-count=1", "-json", "-run", pattern, *packages]
    result = subprocess.run(cmd, cwd=directory, env={**ENV, **env}, stdout=subprocess.PIPE, text=True)
    passed, skipped = set(), set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if result.returncode:
            print(event.get("Output", ""), end="")
        if "Test" in event:
            if event["Action"] == "pass":
                passed.add(event["Test"])
            elif event["Action"] == "skip":
                skipped.add(event["Test"])
    missing = set(required) - passed
    if result.returncode or skipped or missing:
        raise SystemExit(f"{packages} exit={result.returncode} skipped={sorted(skipped)} missing={sorted(missing)}")
    print(f"PASS {directory.name} {packages} ({len(passed)} including subtests)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["library", "openssh", "secret-service", "gopass", "forwarding"])
    args = parser.parse_args()
    if args.suite == "library":
        boundary(ROOT, "./agestore/...")
        boundary(CONSUMER, "./...")
        tests(ROOT, ["./agestore/..."], [
            "TestPolicyRemovalAndHistory", "TestMutationPreservesInaccessibleGroups",
            "TestCrashBeforePublication", "TestConcurrentWriterLock", "TestProtectedIdentityInteroperatesWithAge",
            "TestSnapshotVerifiesAuthenticatedBindings", "TestSnapshotRechecksAfterManifestReplacement",
            "TestArmoredObjectsAndUpstreamAge", "TestTrustAcrossClonesAndCompletion",
            "FuzzFormats", "FuzzPolicy", "FuzzSnapshotManifest",
        ])
        tests(CONSUMER, ["./..."], ["TestLifecycle", "TestSharedStore"])
        subprocess.run(["go", "vet", "-mod=readonly", "./..."], cwd=CONSUMER, env=ENV, check=True)
    elif args.suite == "openssh":
        tests(ROOT, ["./internal/agent", "./internal/cli"], [
            "TestAgentOpenSSHIntegration", "TestAgentDestinationOpenSSHIntegration", "TestAgentSSHAddIntegration",
            "TestAgeOpenSSH/password", "TestAgeOpenSSH/publickey", "TestAgeOpenSSH/denied-user",
            "TestAgeAgentFreshSigning", "TestAgeRegistrationNestedPrompts",
            "TestAgeProtectedIdentityAndCancellation", "TestAgeEncryptedSSHKey", "TestAgePolicyTrust",
        ], "^Test(Age[A-Z].*|AgentOpenSSHIntegration|AgentDestinationOpenSSHIntegration|AgentSSHAddIntegration)$",
            SSHX_AGENT_OPENSSH_INTEGRATION="1")
    elif args.suite == "secret-service":
        names = ["TestSecretServiceIntegration", "TestSecretServiceCacheIntegration", "TestSecretServiceAgentCacheIntegration"]
        tests(ROOT, ["./internal/credential/secretservice"], names, "^(" + "|".join(names) + ")$",
              SSHX_SECRET_SERVICE_INTEGRATION="1")
    elif args.suite == "gopass":
        tests(ROOT, ["./internal/agent"], ["TestGopassKeyIntegration"], "^TestGopassKeyIntegration$",
              SSHX_GOPASS_KEY_INTEGRATION="1")
    else:
        tests(ROOT, ["./internal/agent"], ["TestAgentForwardingOpenSSHIntegration"], "^TestAgentForwarding")


if __name__ == "__main__":
    main()
