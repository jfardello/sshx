package securefile

import (
	"os"
	"os/exec"
	"testing"
)

func TestMacACLChecksOpenedFile(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "identity-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if !safeACL(int(file.Fd())) {
		t.Fatal("plain owner-only file was rejected")
	}
	chmod := func(entry string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "/bin/chmod", "+a", entry, file.Name()).CombinedOutput()
		if err != nil {
			t.Fatalf("add ACL: %v: %s", err, out)
		}
	}
	chmod("everyone deny delete")
	if !safeACL(int(file.Fd())) {
		t.Fatal("deny-only ACL was rejected")
	}
	chmod("everyone allow read")
	if safeACL(int(file.Fd())) {
		t.Fatal("ACL granting read access was accepted")
	}
}
