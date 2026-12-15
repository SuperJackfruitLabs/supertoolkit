package policy

import (
	"strings"
	"testing"
)

// git: true carries git smart HTTP on a service whose grants decide it, so it needs `system: forge`.
func TestGitKeyNeedsGovernedForge(t *testing.T) {
	for name, src := range map[string]string{
		"ungoverned forge": `
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    repositories: [acme/web]
    git: true
`,
		"built-in": `
services:
  github:
    git: true
`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, accessBlock+src))
			if err == nil || !strings.Contains(err.Error(), "git") {
				t.Fatalf("Load = %v, want an error naming git", err)
			}
		})
	}
}

func TestGitKeyOnAGovernedForge(t *testing.T) {
	cfg, err := Load(write(t, accessBlock+governedForge+"    git: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if svc, _ := cfg.Service("forge"); !svc.Git() {
		t.Fatal("Git() = false with git: true")
	}
	cfg, err = Load(write(t, accessBlock+governedForge))
	if err != nil {
		t.Fatal(err)
	}
	if svc, _ := cfg.Service("forge"); svc.Git() {
		t.Fatal("Git() = true without git: true")
	}
}
