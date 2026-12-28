package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jentz/oidc-cli/log"
	"github.com/jentz/oidc-cli/webflow"
)

// Config holds HTTP client configuration.
type Config struct {
	SkipTLSVerify bool              // Skip TLS verification for HTTP requests
	Timeout       time.Duration     // Timeout for HTTP requests
	Transport     http.RoundTripper // Custom HTTP transport, if any
	Logger        *log.Logger       // Logger for client output; if nil, output is discarded
	// Browser opens authorization URLs; nil falls back to webflow.NewBrowser().
	Browser webflow.Browser
	// NoBrowser suppresses automatic browser launch for interactive flows.
	NoBrowser bool
	// Listen creates the callback server's listener; nil falls back to net.Listen.
	Listen func(network, addr string) (net.Listener, error)
}

// SleepFunc is a function that sleeps for a duration, respecting context cancellation.
type SleepFunc func(ctx context.Context, d time.Duration) error

// Client is a wrapper around http.Client with utility methods
type Client struct {
	client    *http.Client
	browser   webflow.Browser
	noBrowser bool
	listen    func(network, addr string) (net.Listener, error)
	sleepFunc SleepFunc // nil falls back to sleepWithContext
	logger    *log.Logger
}

// Response represents an HTTP response with convenience methods
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// NewClient creates a configured HTTP client
func NewClient(cfg *Config) *Client {
	if cfg == nil {
		cfg = &Config{
			Timeout: 10 * time.Second,
		}
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}

	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}

	if httpTransport, ok := transport.(*http.Transport); ok {
		httpTransport = httpTransport.Clone()
		tlsClientConfig := httpTransport.TLSClientConfig.Clone()
		if tlsClientConfig == nil {
			tlsClientConfig = &tls.Config{}
		}
		tlsClientConfig.InsecureSkipVerify = cfg.SkipTLSVerify //nolint:gosec // G402: opt-in through --skip-tls-verify, off by default
		httpTransport.TLSClientConfig = tlsClientConfig
		transport = httpTransport
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Discard()
	}

	browser := cfg.Browser
	if browser == nil {
		browser = webflow.NewBrowser()
	}

	listen := cfg.Listen
	if listen == nil {
		listen = net.Listen
	}

	return &Client{
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
		},
		browser:   browser,
		noBrowser: cfg.NoBrowser,
		listen:    listen,
		logger:    logger,
	}
}

// OpenURL opens url in the client's browser.
func (c *Client) OpenURL(rawURL string) error {
	return c.browser.Open(rawURL)
}

// BrowserDisabled reports whether automatic browser launch is suppressed.
func (c *Client) BrowserDisabled() bool {
	return c.noBrowser
}

// SetSleepFunc sets a custom sleep function, primarily for testing.
// Pass nil to reset to default sleepWithContext behavior.
func (c *Client) SetSleepFunc(fn SleepFunc) {
	c.sleepFunc = fn
}

// sleep delegates to the custom sleep function or falls back to sleepWithContext.
func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.sleepFunc != nil {
		return c.sleepFunc(ctx, d)
	}
	return sleepWithContext(ctx, d)
}

// Do performs an HTTP request and handles response processing
func (c *Client) Do(ctx context.Context, method, rawURL string, body io.Reader, headers map[string]string) (resp *Response, err error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Apply headers
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	httpResp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	defer func() {
		closeErr := httpResp.Body.Close()
		if err == nil && closeErr != nil {
			err = fmt.Errorf("error closing response body: %w", closeErr)
		}
	}()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("unable to read response body: %w", err)
	}

	return &Response{
		StatusCode: httpResp.StatusCode,
		Headers:    httpResp.Header,
		Body:       respBody,
	}, err
}

// Get performs an HTTP GET request
func (c *Client) Get(ctx context.Context, rawURL string, headers map[string]string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, rawURL, nil, headers)
}

// Post performs an HTTP POST request
func (c *Client) Post(ctx context.Context, rawURL string, body io.Reader, headers map[string]string) (*Response, error) {
	return c.Do(ctx, http.MethodPost, rawURL, body, headers)
}

// PostForm sends a form-encoded POST request
func (c *Client) PostForm(ctx context.Context, rawURL string, formValues url.Values, headers map[string]string) (*Response, error) {
	if headers == nil {
		headers = make(map[string]string)
	}
	headers["Content-Type"] = "application/x-www-form-urlencoded"

	return c.Post(ctx, rawURL, strings.NewReader(formValues.Encode()), headers)
}

// PostJSON sends a JSON POST request
func (c *Client) PostJSON(ctx context.Context, rawURL string, data any, headers map[string]string) (*Response, error) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}

	if headers == nil {
		headers = make(map[string]string)
	}
	headers["Content-Type"] = "application/json"

	return c.Post(ctx, rawURL, bytes.NewReader(jsonData), headers)
}

// JSON unmarshals the response body into the provided value
func (r *Response) JSON(v any) error {
	return json.Unmarshal(r.Body, v)
}

// String returns the response body as a string
func (r *Response) String() string {
	return string(r.Body)
}

// IsSuccess returns true if the response status code is in the 2xx range
func (r *Response) IsSuccess() bool {
	return r.StatusCode >= 200 && r.StatusCode < 300
}
