package pkgmgr

import (
	"fmt"
	"regexp"
	"strings"
)

var validPkgID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:~/-]{0,127}$`)

type Item struct {
	Manager   string `json:"manager"`    // winget | apt | dnf | flatpak | snap | choco | cargo
	PackageID string `json:"package_id"` // exact package identifier
	Action    string `json:"action"`     // install | upgrade
}

// ValidateItem checks manager, action, and package ID against a strict allowlist.
func ValidateItem(it Item) error {
	mgr := strings.ToLower(strings.TrimSpace(it.Manager))
	switch mgr {
	case "winget", "apt", "dnf", "flatpak", "snap", "choco", "cargo":
	default:
		return fmt.Errorf("unsupported package manager %q", it.Manager)
	}
	act := strings.ToLower(strings.TrimSpace(it.Action))
	if act != "install" && act != "upgrade" {
		return fmt.Errorf("unsupported package action %q (expected install or upgrade)", it.Action)
	}
	id := strings.TrimSpace(it.PackageID)
	if id == "" || strings.HasPrefix(id, "-") || strings.Contains(id, "..") || !validPkgID.MatchString(id) {
		return fmt.Errorf("invalid package identifier %q", it.PackageID)
	}
	return nil
}

// BuildCommand returns the executable and argv slice for a validated package action.
func BuildCommand(it Item) (string, []string, error) {
	if err := ValidateItem(it); err != nil {
		return "", nil, err
	}
	mgr := strings.ToLower(strings.TrimSpace(it.Manager))
	act := strings.ToLower(strings.TrimSpace(it.Action))
	id := strings.TrimSpace(it.PackageID)

	switch mgr {
	case "winget":
		if act == "upgrade" {
			return "winget", []string{"upgrade", "--id", id, "--exact", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"}, nil
		}
		return "winget", []string{"install", "--id", id, "--exact", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"}, nil
	case "apt":
		if act == "upgrade" {
			return "sudo", []string{"apt-get", "install", "--only-upgrade", "-y", id}, nil
		}
		return "sudo", []string{"apt-get", "install", "-y", id}, nil
	case "dnf":
		if act == "upgrade" {
			return "sudo", []string{"dnf", "upgrade", "-y", id}, nil
		}
		return "sudo", []string{"dnf", "install", "-y", id}, nil
	case "flatpak":
		if act == "upgrade" {
			return "flatpak", []string{"update", "-y", id}, nil
		}
		return "flatpak", []string{"install", "-y", id}, nil
	case "snap":
		if act == "upgrade" {
			return "sudo", []string{"snap", "refresh", id}, nil
		}
		return "sudo", []string{"snap", "install", id}, nil
	case "choco":
		if act == "upgrade" {
			return "choco", []string{"upgrade", id, "-y"}, nil
		}
		return "choco", []string{"install", id, "-y"}, nil
	case "cargo":
		return "cargo", []string{"install", id}, nil
	default:
		return "", nil, fmt.Errorf("unsupported package manager %q", mgr)
	}
}
