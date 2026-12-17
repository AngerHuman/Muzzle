package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const logPrefix = "[muzzle-mcp]"

const initializeJSON = `{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"muzzle","version":"1.0.0"}}`

// Byte-identical to clients/basic, clients/zig and clients/rust.
//
//go:embed tools.json
var toolsListJSON string

var toolsList = strings.TrimRight(toolsListJSON, " \t\r\n")

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type contentPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []contentPart `json:"content"`
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		logf("%s", err)
		os.Exit(1)
	}

	a := newAPI(cfg)
	input := bufio.NewReaderSize(os.Stdin, 64*1024)
	output := bufio.NewWriterSize(os.Stdout, 64*1024)

	initialized := false

	for {
		line, oversized, eof, readErr := readLine(input, maxMessageBytes)
		if readErr != nil {
			os.Exit(1)
		}
		if oversized {
			logf("Incoming message exceeded %d bytes, discarding", maxMessageBytes)
			continue
		}
		if eof {
			break
		}

		if err := handleLine(output, a, &initialized, line); err != nil {
			os.Exit(1)
		}
	}

	_ = output.Flush()
}

func handleLine(out *bufio.Writer, a *api, initialized *bool, line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}

	var message map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &message); err != nil {
		// Valid JSON that is not an object (123, "str", [..]) is ignored
		// silently, like clients/basic: JSON.parse succeeds there and the
		// missing id yields no response.
		if json.Valid(trimmed) {
			return nil
		}
		logf("Failed to parse: %s", truncate(string(trimmed), 200))
		return nil
	}

	id := message["id"]

	methodRaw, hasMethod := message["method"]
	var method string
	methodIsString := false
	if hasMethod {
		if err := json.Unmarshal(methodRaw, &method); err == nil {
			methodIsString = true
		}
	}

	if !methodIsString {
		if id == nil {
			return nil
		}
		unknown := "undefined"
		if hasMethod {
			unknown = string(methodRaw)
		}
		return respondError(out, id, -32601, "Unknown method: "+unknown)
	}

	switch method {
	case "initialize":
		return respondResult(out, id, []byte(initializeJSON))
	case "notifications/initialized":
		*initialized = true
		logf("Server initialized")
		return nil
	case "tools/list":
		return respondResult(out, id, []byte(toolsList))
	case "tools/call":
		return handleToolCall(out, a, *initialized, id, message["params"])
	case "ping":
		if id == nil {
			return nil
		}
		return respondResult(out, id, []byte("{}"))
	case "resources/list":
		if id == nil {
			return nil
		}
		return respondResult(out, id, []byte(`{"resources":[]}`))
	case "prompts/list":
		if id == nil {
			return nil
		}
		return respondResult(out, id, []byte(`{"prompts":[]}`))
	case "notifications/cancelled":
		if id == nil {
			return nil
		}
		return respondResult(out, id, []byte("{}"))
	default:
		if id == nil {
			return nil
		}
		return respondError(out, id, -32601, "Unknown method: "+method)
	}
}

func handleToolCall(out *bufio.Writer, a *api, initialized bool, id json.RawMessage, paramsRaw json.RawMessage) error {
	if !initialized {
		return respondError(out, id, -32002, "Server not initialized")
	}

	var name string
	namePresent := false
	var args map[string]any

	if len(paramsRaw) > 0 {
		var params struct {
			Name      json.RawMessage `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(paramsRaw, &params); err == nil {
			if len(params.Name) > 0 && json.Unmarshal(params.Name, &name) == nil {
				namePresent = true
			}
			if len(params.Arguments) > 0 {
				_ = json.Unmarshal(params.Arguments, &args)
			}
		}
	}

	if !namePresent {
		return respondError(out, id, -32000, "Tool undefined not found")
	}

	result := executeTool(a, name, args)
	if result.fail != "" {
		return respondError(out, id, -32000, result.fail)
	}

	rendered, err := compactJSON(toolResult{
		Content: []contentPart{{Type: "text", Text: result.text}},
	})
	if err != nil {
		return err
	}

	return respondResult(out, id, rendered)
}

func respondResult(out *bufio.Writer, id json.RawMessage, result json.RawMessage) error {
	return respond(out, envelope{JSONRPC: "2.0", ID: id, Result: result})
}

func respondError(out *bufio.Writer, id json.RawMessage, code int, message string) error {
	return respond(out, envelope{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	})
}

func respond(out *bufio.Writer, message envelope) error {
	payload, err := compactJSON(message)
	if err != nil {
		return err
	}

	logf(">>> %s", truncate(string(payload), 300))

	if _, err := out.Write(payload); err != nil {
		return err
	}
	if err := out.WriteByte('\n'); err != nil {
		return err
	}
	return out.Flush()
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, logPrefix+" "+format+"\n", args...)
}
