package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
)

const (
	secretPlaceholder = "{{SECRET}}"
	redacted          = "[REDACTED]"
)

type outcome struct {
	text string
	fail string
}

type injectResult struct {
	ExitCode int    `json:"exitCode"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type restResult struct {
	Status     int    `json:"status"`
	StatusText string `json:"statusText"`
	Body       string `json:"body"`
}

func executeTool(a *api, name string, args map[string]any) outcome {
	switch name {
	case "get_plain_secret":
		return plain(a, args)
	case "list_secrets":
		return list(a)
	case "inject_secret":
		return inject(a, args)
	case "rest_request":
		return rest(a, args)
	default:
		return outcome{fail: "Tool " + name + " not found"}
	}
}

func plain(a *api, args map[string]any) outcome {
	key := argString(args, "key")
	if key == "" {
		return outcome{fail: "Key is required"}
	}

	secret, failure := fetchSecret(a, key)
	if failure != "" {
		return outcome{fail: failure}
	}

	return outcome{text: secret}
}

func list(a *api) outcome {
	body, failure := a.listSecrets()
	if failure != "" {
		return outcome{fail: failure}
	}

	var keys []string
	if err := unmarshalJSON([]byte(body), &keys); err != nil {
		return outcome{fail: invalidJSON(body)}
	}

	rendered, err := prettyJSON(keys)
	if err != nil {
		return outcome{fail: err.Error()}
	}

	return outcome{text: string(rendered)}
}

func inject(a *api, args map[string]any) outcome {
	key := argString(args, "key")
	if key == "" {
		return outcome{fail: "key is required"}
	}
	envVar := argString(args, "envVar")
	if envVar == "" {
		return outcome{fail: "envVar is required"}
	}
	command := argString(args, "command")
	if command == "" {
		return outcome{fail: "command is required"}
	}

	secret, failure := fetchSecret(a, key)
	if failure != "" {
		return outcome{fail: failure}
	}

	cmd := exec.Command(command, argStrings(args, "args")...)
	cmd.Env = envWith(os.Environ(), envVar, secret)
	if cwd := argString(args, "cwd"); cwd != "" {
		cmd.Dir = cwd
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			if exitCode < 0 {
				// Killed by a signal: Go reports -1, the other clients 128+signal.
				exitCode = 128
			}
		} else {
			return outcome{fail: spawnFailure(err, command)}
		}
	}

	rendered, err := prettyJSON(injectResult{
		ExitCode: exitCode,
		Stdout:   redact(stdout.String(), secret),
		Stderr:   redact(stderr.String(), secret),
	})
	if err != nil {
		return outcome{fail: err.Error()}
	}

	return outcome{text: string(rendered)}
}

func rest(a *api, args map[string]any) outcome {
	key := argString(args, "key")
	if key == "" {
		return outcome{fail: "key is required"}
	}
	url := argString(args, "url")
	if url == "" {
		return outcome{fail: "url is required"}
	}

	method := "GET"
	if value := argString(args, "method"); value != "" {
		method = strings.ToUpper(value)
	}

	secret, failure := fetchSecret(a, key)
	if failure != "" {
		return outcome{fail: failure}
	}

	var body *string
	if value, ok := args["body"].(string); ok {
		resolved := strings.ReplaceAll(value, secretPlaceholder, secret)
		body = &resolved
	}

	// Same guard as the other clients: Bun's fetch rejects this.
	if body != nil && (method == "GET" || method == "HEAD") {
		return outcome{fail: "fetch() request with GET/HEAD method cannot have body."}
	}

	result, failure := a.fetch(request{
		method:  method,
		url:     strings.ReplaceAll(url, secretPlaceholder, secret),
		headers: resolveHeaders(args, secret),
		body:    body,
	})
	if failure != "" {
		return outcome{fail: redact(failure, secret)}
	}

	rendered, err := prettyJSON(restResult{
		Status:     result.status,
		StatusText: result.statusText,
		Body:       redact(result.body, secret),
	})
	if err != nil {
		return outcome{fail: err.Error()}
	}

	return outcome{text: string(rendered)}
}

func fetchSecret(a *api, key string) (string, string) {
	body, failure := a.getSecret(key)
	if failure != "" {
		return "", failure
	}

	var secret string
	if err := unmarshalJSON([]byte(body), &secret); err != nil {
		return "", invalidJSON(body)
	}

	return secret, ""
}

func resolveHeaders(args map[string]any, secret string) map[string]string {
	raw, ok := args["headers"].(map[string]any)
	if !ok {
		return nil
	}

	headers := make(map[string]string, len(raw))
	for name, value := range raw {
		text, ok := value.(string)
		if !ok {
			continue
		}
		headers[name] = strings.ReplaceAll(text, secretPlaceholder, secret)
	}

	return headers
}

func argString(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	value, ok := args[key].(string)
	if !ok {
		return ""
	}
	return value
}

func argStrings(args map[string]any, key string) []string {
	if args == nil {
		return nil
	}

	raw, ok := args[key].([]any)
	if !ok {
		return nil
	}

	values := make([]string, 0, len(raw))
	for _, item := range raw {
		text, _ := item.(string)
		values = append(values, text)
	}
	return values
}

func redact(text string, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, redacted)
}

func envWith(env []string, name string, value string) []string {
	prefix := name + "="
	result := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			result = append(result, entry)
		}
	}
	return append(result, prefix+value)
}

func spawnFailure(err error, command string) string {
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		switch {
		case errors.Is(execErr.Err, exec.ErrNotFound):
			return fmt.Sprintf("Executable not found in $PATH: %q", command)
		case errors.Is(execErr.Err, fs.ErrPermission):
			return fmt.Sprintf("Permission denied: %s", command)
		}
	}

	return "Failed to spawn command: " + err.Error()
}

func invalidJSON(body string) string {
	return "Invalid JSON response: " + truncate(body, 512)
}
