package conformance

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/raillint/pkg/rail"
	"github.com/dnoe/raillint/pkg/teltsi"
)

func TestConformanceFixtures(t *testing.T) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) < 10 {
		t.Fatalf("expected >=10 fixtures, got %d", len(entries))
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		t.Run(e.Name(), func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", e.Name()))
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			rep, inspErr := rail.Inspect(b, rail.InspectOptions{})
			switch {
			case strings.Contains(e.Name(), "xxe"):
				if !errors.Is(inspErr, teltsi.ErrXXEForbidden) {
					t.Fatalf("expected ErrXXEForbidden, got %v", inspErr)
				}
			case strings.Contains(e.Name(), "deep_nesting"):
				if !errors.Is(inspErr, teltsi.ErrDeepNesting) {
					t.Fatalf("expected ErrDeepNesting, got %v", inspErr)
				}
			case strings.Contains(e.Name(), "phi"):
				if !errors.Is(inspErr, teltsi.ErrPHIProhibited) {
					t.Fatalf("expected ErrPHIProhibited, got %v", inspErr)
				}
			case strings.Contains(e.Name(), "invalid"):
				if rep.OK {
					t.Fatalf("expected invalid fixture to fail: %+v", rep)
				}
			default:
				if inspErr != nil || !rep.OK {
					t.Fatalf("expected valid fixture %s: err=%v rep=%+v", e.Name(), inspErr, rep)
				}
			}
		})
	}
}
