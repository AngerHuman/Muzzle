package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

type fetched struct {
	status     int
	statusText string
	body       string
}

type request struct {
	method  string
	url     string
	headers map[string]string
	body    *string
}

// HTTP counterpart of clients/basic/src/api/http.ts.
type api struct {
	baseURL string
	token   string
	client  *http.Client
}

func newAPI(cfg config) *api {
	return &api{
		baseURL: cfg.baseURL,
		token:   cfg.token,
		client:  &http.Client{},
	}
}

// listSecrets returns the raw response body, mirroring HttpApi.list.
func (a *api) listSecrets() (string, string) {
	return a.authenticatedGet(a.baseURL + "/_temp/secret")
}

// getSecret returns the raw response body, mirroring HttpApi.get.
func (a *api) getSecret(key string) (string, string) {
	return a.authenticatedGet(a.baseURL + "/_temp/secret/" + key)
}

func (a *api) authenticatedGet(url string) (string, string) {
	result, failure := a.fetch(request{
		method: http.MethodGet,
		url:    url,
		headers: map[string]string{
			"content-type": "application/json",
			"x-token":      a.token,
		},
	})
	if failure != "" {
		return "", failure
	}

	if result.status < 200 || result.status >= 300 {
		return "", fmt.Sprintf("HTTP %d %s: %s", result.status, result.statusText, result.body)
	}

	return result.body, ""
}

func (a *api) fetch(req request) (fetched, string) {
	var body io.Reader
	if req.body != nil {
		body = strings.NewReader(*req.body)
	}

	httpReq, err := http.NewRequest(req.method, req.url, body)
	if err != nil {
		return fetched{}, "network error: " + err.Error()
	}

	for name, value := range req.headers {
		httpReq.Header.Set(name, value)
	}

	response, err := a.client.Do(httpReq)
	if err != nil {
		return fetched{}, networkMessage(err)
	}
	defer response.Body.Close()

	payload, err := io.ReadAll(response.Body)
	if err != nil {
		return fetched{}, networkMessage(err)
	}

	return fetched{
		status:     response.StatusCode,
		statusText: statusText(response.Status),
		body:       string(payload),
	}, ""
}

// statusText turns "500 Internal Server Error" into "Internal Server Error".
func statusText(status string) string {
	if index := strings.IndexByte(status, ' '); index >= 0 {
		return status[index+1:]
	}
	return ""
}

// networkMessage keeps transport errors close to what Bun, Zig and Rust report.
func networkMessage(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "ENOTFOUND: Unable to resolve the hostname."
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "ETIMEDOUT: The operation timed out."
	}

	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "ECONNREFUSED: Unable to connect. Is the computer able to access the url?"
	case errors.Is(err, syscall.ECONNRESET):
		return "ECONNRESET: The connection was reset by the server."
	}

	var netOpErr *net.OpError
	if errors.As(err, &netOpErr) && netOpErr.Op == "dial" {
		return "network error: " + err.Error()
	}

	return "network error: " + err.Error()
}
