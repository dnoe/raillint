package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/raillint/pkg/clm"
	"github.com/dnoe/raillint/pkg/evn"
)

func TestCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "raillint 0.1.1") {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	cd, _ := evn.ComputeCheckDigit("31804950001")
	if code := run([]string{"evn", "31804950001" + string(cd)}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("evn failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	if code := run([]string{"mcp"}, in, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"rail_inspect"`) {
		t.Fatalf("mcp failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Oversized file (>16 MiB) must be rejected cleanly.
	tmp := filepath.Join(t.TempDir(), "huge.clm")
	if err := os.WriteFile(tmp, make([]byte, clm.MaxPayloadBytes+10), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", tmp}, nil, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "16 MiB") {
		t.Fatalf("expected exit 2 oversized error, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"aei", tmp}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "16 MiB") {
		t.Fatalf("expected aei oversized error, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
