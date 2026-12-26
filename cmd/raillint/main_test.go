package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dnoe/raillint/pkg/evn"
)

func TestCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "raillint 0.1.0") {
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
}
