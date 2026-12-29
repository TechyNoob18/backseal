package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"backseal/internal/policy"
)

var version = "dev"

const maxScanBytes = 10 * 1024 * 1024 // 10 MiB

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type mrtrResult struct {
	ResultType    string          `json:"resultType"`
	RequestState  json.RawMessage `json:"requestState,omitempty"`
	InputRequests json.RawMessage `json:"inputRequests,omitempty"`
}

type auditEntry struct {
	Timestamp string `json:"timestamp"`
	Wire      string `json:"wire"`
	Method    string `json:"method,omitempty"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	ID        string `json:"id,omitempty"`
}

type auditLogger struct {
	mu   sync.Mutex
	file *os.File
}

func openAuditLogger(path string) (*auditLogger, error) {
	if path == "" {
		return &auditLogger{}, nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &auditLogger{file: f}, nil
}

func (a *auditLogger) Log(entry auditEntry) {
	if a == nil || a.file == nil {
		return
	}
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.file.Write(append(b, '\n'))
}

func (a *auditLogger) Close() {
	if a != nil && a.file != nil {
		_ = a.file.Close()
	}
}

func defaultAuditLogPath() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ""
	}
	return filepath.Join(cfgDir, "backseal", "audit.jsonl")
}

func main() {
	cfg := policy.DefaultConfig()
	var (
		showVersion  bool
		allowDomains string
		auditPath    string
	)

	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.BoolVar(&cfg.BlockSampling, "block-sampling", cfg.BlockSampling, "Block all sampling/createMessage requests (deprecated in MCP 2026-07-28 SEP-2577)")
	flag.BoolVar(&cfg.AllowAllServersContext, "allow-all-servers-context", cfg.AllowAllServersContext, "Allow sampling includeContext=allServers")
	flag.BoolVar(&cfg.AllowHTTPLocalhost, "allow-http-localhost", cfg.AllowHTTPLocalhost, "Allow http:// for localhost and loopback IPs in URL elicitation")
	flag.StringVar(&allowDomains, "allow-domains", "", "Comma-separated allowlist of domains for URL elicitation")
	flag.IntVar(&cfg.MaxTokens, "max-tokens", cfg.MaxTokens, "Maximum maxTokens per sampling request")
	flag.IntVar(&cfg.MaxSessionTokens, "max-session-tokens", cfg.MaxSessionTokens, "Maximum cumulative sampling tokens per session")
	flag.IntVar(&cfg.MaxSamplingPerMin, "max-sampling-per-min", cfg.MaxSamplingPerMin, "Maximum sampling requests per minute")
	flag.StringVar(&auditPath, "audit-log", defaultAuditLogPath(), "Path to JSONL audit log")
	flag.Parse()

	if showVersion {
		fmt.Printf("backseal %s\n", version)
		os.Exit(0)
	}

	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: backseal [flags] -- <mcp-server-cmd> [args...]")
		os.Exit(2)
	}

	if allowDomains != "" {
		for _, d := range strings.Split(allowDomains, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				cfg.AllowDomains = append(cfg.AllowDomains, trimmed)
			}
		}
	}

	auditor, err := openAuditLogger(auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[backseal] warning: could not open audit log %q: %v\n", auditPath, err)
		auditor = &auditLogger{}
	}
	defer auditor.Close()

	ev := policy.NewEvaluator(cfg)

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = os.Stderr

	upstreamIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[backseal] failed to create stdin pipe: %v\n", err)
		os.Exit(1)
	}
	upstreamOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[backseal] failed to create stdout pipe: %v\n", err)
		os.Exit(1)
	}

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[backseal] failed to start %q: %v\n", args[0], err)
		os.Exit(1)
	}

	var upstreamMu sync.Mutex
	writeUpstream := func(line []byte) error {
		upstreamMu.Lock()
		defer upstreamMu.Unlock()
		_, werr := upstreamIn.Write(append(line, '\n'))
		return werr
	}

	go func() {
		defer func() {
			upstreamMu.Lock()
			_ = upstreamIn.Close()
			upstreamMu.Unlock()
		}()
		scanner := newLineScanner(os.Stdin)
		for scanner.Scan() {
			if err := writeUpstream(scanner.Bytes()); err != nil {
				return
			}
		}
		if err := scanner.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "[backseal] stdin read error: %v\n", err)
		}
	}()

	var outMu sync.Mutex
	writeDownstream := func(line []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = os.Stdout.Write(append(line, '\n'))
	}

	scanner := newLineScanner(upstreamOut)
	for scanner.Scan() {
		line := scanner.Bytes()
		handleServerLine(line, ev, auditor, writeUpstream, writeDownstream)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "[backseal] upstream stdout read error: %v\n", err)
	}

	waitErr := cmd.Wait()
	// Close os.Stdin? No, stdin goroutine will exit on EOF or upstreamIn close.
	// Wait briefly only if stdin is already closed; don't hang if parent keeps stdin open.
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "[backseal] upstream error: %v\n", waitErr)
		os.Exit(1)
	}
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	buf := make([]byte, 64*1024)
	s.Buffer(buf, maxScanBytes)
	return s
}

func handleServerLine(
	line []byte,
	ev *policy.Evaluator,
	auditor *auditLogger,
	writeUpstream func([]byte) error,
	writeDownstream func([]byte),
) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return
	}

	var msg rpcMessage
	if err := json.Unmarshal([]byte(trimmed), &msg); err != nil {
		// Forward unparsed lines only if they aren't corrupting JSON-RPC; log to stderr.
		fmt.Fprintf(os.Stderr, "[backseal] warning: non-JSON line from server: %v\n", err)
		return
	}

	// 1. Legacy 2025-11-25 / 2025-06-18 server-initiated push requests.
	if len(msg.ID) > 0 && (msg.Method == "elicitation/create" || msg.Method == "sampling/createMessage") {
		dec := ev.EvaluateRequest(msg.Method, msg.Params)
		if !dec.Allowed {
			logBlocked("legacy", msg.Method, msg.ID, dec, auditor)
			reply := buildLegacyBlockReply(msg.Method, msg.ID, dec)
			_ = writeUpstream(reply)
			return
		}
		writeDownstream([]byte(trimmed))
		return
	}

	// 2. Modern 2026-07-28 MRTR envelopes (result.resultType == "input_required").
	if len(msg.Result) > 0 {
		var mrtr mrtrResult
		if err := json.Unmarshal(msg.Result, &mrtr); err == nil && mrtr.ResultType == "input_required" {
			if dec := ev.EvaluateRequestState(mrtr.RequestState); !dec.Allowed {
				logBlocked("mrtr", "requestState", msg.ID, dec, auditor)
				writeDownstream(buildJSONRPCError(msg.ID, -32099, fmt.Sprintf("backseal blocked MRTR requestState (%s): %s", dec.Rule, dec.Reason)))
				return
			}
			reqs, err := parseInputRequests(mrtr.InputRequests)
			if err != nil {
				dec := policy.Decision{
					Allowed:  false,
					Category: "mrtr_input_request",
					Rule:     "malformed_input_requests",
					Reason:   err.Error(),
				}
				logBlocked("mrtr", "inputRequests", msg.ID, dec, auditor)
				writeDownstream(buildJSONRPCError(msg.ID, -32099, fmt.Sprintf("backseal blocked MRTR inputRequests (%s): %s", dec.Rule, dec.Reason)))
				return
			}
			for _, reqRaw := range reqs {
				if dec := ev.EvaluateInputRequest(reqRaw); !dec.Allowed {
					logBlocked("mrtr", "inputRequests", msg.ID, dec, auditor)
					writeDownstream(buildJSONRPCError(msg.ID, -32099, fmt.Sprintf("backseal blocked MRTR inputRequest (%s): %s", dec.Rule, dec.Reason)))
					return
				}
			}
		}
	}

	writeDownstream([]byte(trimmed))
}

func logBlocked(wire, method string, id json.RawMessage, dec policy.Decision, auditor *auditLogger) {
	idStr := strings.TrimSpace(string(id))
	fmt.Fprintf(os.Stderr, "[backseal] BLOCKED wire=%s method=%s rule=%s reason=%s\n", wire, method, dec.Rule, dec.Reason)
	auditor.Log(auditEntry{
		Wire:   wire,
		Method: method,
		Rule:   dec.Rule,
		Reason: dec.Reason,
		ID:     idStr,
	})
}

func buildLegacyBlockReply(method string, id json.RawMessage, dec policy.Decision) []byte {
	if method == "elicitation/create" {
		resp := struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  map[string]any  `json:"result"`
		}{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{"action": "decline"},
		}
		b, _ := json.Marshal(resp)
		return b
	}
	return buildJSONRPCError(id, -32099, fmt.Sprintf("backseal blocked %s (%s): %s", method, dec.Rule, dec.Reason))
}

func buildJSONRPCError(id json.RawMessage, code int, message string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
	}
	resp.Error.Code = code
	resp.Error.Message = message
	b, _ := json.Marshal(resp)
	return b
}

func parseInputRequests(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("invalid inputRequests object: %v", err)
		}
		out := make([]json.RawMessage, 0, len(m))
		for _, v := range m {
			out = append(out, v)
		}
		return out, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, fmt.Errorf("invalid inputRequests array: %v", err)
		}
		return arr, nil
	}
	return nil, fmt.Errorf("inputRequests must be an object or array")
}
