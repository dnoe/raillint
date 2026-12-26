package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dnoe/raillint/pkg/aei"
	"github.com/dnoe/raillint/pkg/clm"
	"github.com/dnoe/raillint/pkg/evn"
	"github.com/dnoe/raillint/pkg/rail"
	"github.com/dnoe/raillint/pkg/railx12"
	"github.com/dnoe/raillint/pkg/redact"
	"github.com/dnoe/raillint/pkg/teltsi"
)

const version = "0.1.1"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "raillint %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "check", "parse":
		return cmdInspect(rest, stdin, stdout, stderr)
	case "clm":
		return cmdCLM(rest, stdin, stdout, stderr)
	case "aei":
		return cmdAEI(rest, stdin, stdout, stderr)
	case "evn":
		return cmdEVN(rest, stdout, stderr)
	case "x12":
		return cmdX12(rest, stdin, stdout, stderr)
	case "teltsi":
		return cmdTELTSI(rest, stdin, stdout, stderr)
	case "ack":
		return cmdAck(rest, stdin, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "mcp":
		return cmdMCP(stdin, stdout)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", cmd)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `raillint — 100% offline zero-float freight rail CLI & MCP server (CLM, AAR S-918, UIC EVN, Rail X12, EU TEL TSI)

Usage:
  raillint check   [--json] [file|-]
  raillint parse   [--json] [file|-]
  raillint clm     [--free-time-min 2880] [--daily-rate-cents 7500] [--json] [file|-]
  raillint aei     <32-hex-tag | consist-file> [--json]
  raillint evn     [--json] <12-digit-evn>
  raillint x12     [--json] [file|-]
  raillint teltsi  [--json] [file|-]
  raillint ack     [--type 997|999] [file|-]
  raillint redact  [file|-]
  raillint mcp
  raillint version`)
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, clm.MaxPayloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > clm.MaxPayloadBytes {
		return nil, clm.ErrOversized
	}
	return b, nil
}

func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f)
}

func readInput(paths []string, stdin io.Reader) ([]byte, error) {
	if len(paths) == 0 || paths[0] == "-" {
		return readBounded(stdin)
	}
	return readBoundedFile(paths[0])
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func cmdInspect(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	rep, err := rail.Inspect(raw, rail.InspectOptions{})
	if err != nil && rep.Format == "" {
		writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	if *asJSON {
		writeJSON(stdout, rep)
	} else {
		status := "PASS"
		if !rep.OK {
			status = "FAIL"
		}
		fmt.Fprintf(stdout, "%s format=%s\n", status, rep.Format)
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func cmdCLM(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	freeMin := fs.Int64("free-time-min", 2880, "free time in minutes")
	rateCents := fs.Int64("daily-rate-cents", 7500, "daily demurrage rate in cents")
	_ = fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	batch, err := clm.Parse(raw, clm.ParseOptions{})
	if err != nil && batch.RecordCount == 0 {
		writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	tl := clm.AnalyzeTimeline(batch.Records, clm.DemurrageOptions{
		FreeTimeMinutes: *freeMin,
		DailyRateCents:  *rateCents,
	})
	writeJSON(stdout, map[string]any{"ok": batch.OK, "clm": batch, "demurrage": tl})
	if !batch.OK {
		return 1
	}
	return 0
}

func cmdAEI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aei", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		raw, err := readInput(nil, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read error: %v\n", err)
			return 2
		}
		rep, err := aei.ParseConsist(raw)
		if err != nil {
			writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
			return 1
		}
		writeJSON(stdout, rep)
		if !rep.OK {
			return 1
		}
		return 0
	}
	arg := fs.Arg(0)
	if st, sErr := os.Stat(arg); sErr == nil && !st.IsDir() {
		b, rErr := readBoundedFile(arg)
		if rErr != nil {
			writeJSON(stdout, map[string]any{"ok": false, "error": rErr.Error()})
			return 1
		}
		rep, pErr := aei.ParseConsist(b)
		if pErr != nil {
			writeJSON(stdout, map[string]any{"ok": false, "error": pErr.Error()})
			return 1
		}
		writeJSON(stdout, rep)
		if !rep.OK {
			return 1
		}
		return 0
	}
	tag, err := aei.DecodeHex(arg)
	if err != nil {
		writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	writeJSON(stdout, tag)
	return 0
}

func cmdEVN(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evn", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: raillint evn <12-digit-evn>")
		return 2
	}
	parsed, err := evn.Parse(strings.Join(fs.Args(), " "))
	writeJSON(stdout, parsed)
	if err != nil || !parsed.Valid {
		return 1
	}
	return 0
}

func cmdX12(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("x12", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := railx12.Parse(raw)
	if err != nil {
		writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	writeJSON(stdout, doc)
	if !doc.OK {
		return 1
	}
	return 0
}

func cmdTELTSI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("teltsi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("json", true, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := teltsi.Parse(raw)
	if err != nil {
		writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	writeJSON(stdout, map[string]any{"ok": doc.OK, "tel_tsi": doc, "profiles": teltsi.AuditProfiles(doc)})
	if !doc.OK {
		return 1
	}
	return 0
}

func cmdAck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ackType := fs.String("type", "997", "997 or 999")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := railx12.Parse(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse error: %v\n", err)
		return 1
	}
	ack, err := railx12.SynthesizeAck(doc, *ackType, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "ack error: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, ack)
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := readInput(args, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, redact.Payload(raw))
	return 0
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func cmdMCP(stdin io.Reader, stdout io.Writer) int {
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 0, 64<<10), 20<<20)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	for sc.Scan() {
		var req rpcReq
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		var result any
		var rpcErr any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "raillint", "version": version},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			result = map[string]any{
				"tools": []map[string]any{
					{"name": "rail_inspect", "description": "Auto-detect and validate CLM, AAR S-918 AEI, UIC EVN, Rail X12 (404/417/410/418/322), or EU TEL TSI XML", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"payload": map[string]any{"type": "string"}}, "required": []string{"payload"}}},
					{"name": "aei_decode", "description": "Decode a 128-bit (32 hex) AAR S-918 passive RFID tag", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"hex": map[string]any{"type": "string"}}, "required": []string{"hex"}}},
					{"name": "evn_validate", "description": "Validate and decode a 12-digit UIC European Vehicle Number (Luhn check digit)", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"evn": map[string]any{"type": "string"}}, "required": []string{"evn"}}},
					{"name": "x12_ack", "description": "Synthesize an X12 997 or 999 acknowledgment from a Rail X12 payload", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"payload": map[string]any{"type": "string"}, "ack_type": map[string]any{"type": "string"}}, "required": []string{"payload"}}},
				},
			}
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			var out any
			var callErr error
			switch p.Name {
			case "rail_inspect":
				s, _ := p.Arguments["payload"].(string)
				out, callErr = rail.Inspect([]byte(s), rail.InspectOptions{})
			case "aei_decode":
				s, _ := p.Arguments["hex"].(string)
				out, callErr = aei.DecodeHex(s)
			case "evn_validate":
				s, _ := p.Arguments["evn"].(string)
				out, callErr = evn.Parse(s)
			case "x12_ack":
				s, _ := p.Arguments["payload"].(string)
				at, _ := p.Arguments["ack_type"].(string)
				doc, e := railx12.Parse([]byte(s))
				if e != nil {
					callErr = e
				} else {
					out, callErr = railx12.SynthesizeAck(doc, at, time.Now().UTC())
				}
			default:
				rpcErr = map[string]any{"code": -32601, "message": "unknown tool"}
			}
			if rpcErr == nil {
				b, _ := json.Marshal(out)
				isErr := callErr != nil
				if callErr != nil {
					b = []byte(callErr.Error())
				}
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}, "isError": isErr}
			}
		default:
			rpcErr = map[string]any{"code": -32601, "message": "method not found"}
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = result
		}
		_ = enc.Encode(resp)
	}
	return 0
}
