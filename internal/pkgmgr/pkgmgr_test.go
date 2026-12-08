package pkgmgr

import "testing"

func TestValidateAndBuildCommand(t *testing.T) {
	bin, args, err := BuildCommand(Item{Manager: "winget", PackageID: "Git.Git", Action: "upgrade"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bin != "winget" || len(args) < 3 || args[0] != "upgrade" || args[2] != "Git.Git" {
		t.Fatalf("unexpected winget command: %s %v", bin, args)
	}

	bin, args, err = BuildCommand(Item{Manager: "apt", PackageID: "openssl", Action: "install"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bin != "sudo" || args[0] != "apt-get" || args[len(args)-1] != "openssl" {
		t.Fatalf("unexpected apt command: %s %v", bin, args)
	}

	bad := []Item{
		{Manager: "winget", PackageID: "Git.Git; rm -rf /", Action: "install"},
		{Manager: "apt", PackageID: "--force-yes", Action: "upgrade"},
		{Manager: "apt", PackageID: "../etc/passwd", Action: "install"},
		{Manager: "unknown", PackageID: "curl", Action: "install"},
		{Manager: "apt", PackageID: "curl", Action: "remove"},
	}
	for _, it := range bad {
		if _, _, err := BuildCommand(it); err == nil {
			t.Errorf("expected rejection for %+v", it)
		}
	}
}
