// Package uploader uploads the artifact + signed attestation to the
// citrs store ingestion endpoint (POST /api/desktop/publish on the
// marketplace origin, authenticated with the x-citrs-app-token write
// token from the deviceSign flow — see cmd/login.go).
//
// The store verifies, server-side: token scope, minimum CLI version,
// attestation signature, artifact SHA-256 equality, and verdict. The
// client never sends source code — only the compiled artifact bytes
// and the attestation JSON.
package uploader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
)

// PublishPath is the ingestion route on the marketplace origin.
const PublishPath = "/api/desktop/publish"

// TokenHeader is the citrs desktop token header (matches
// APP_READ_TOKEN_HEADER in the marketplace / CITRS_APP_READ_TOKEN_HEADER
// in citrs lab).
const TokenHeader = "x-citrs-app-token"

// ErrVersionTooOld is returned on HTTP 426 (CLI below store minimum).
var ErrVersionTooOld = fmt.Errorf("publisher-cli version is below the store minimum; run: publisher-cli update")

// ErrUnauthorized is returned on HTTP 401/403.
var ErrUnauthorized = fmt.Errorf("store rejected the token (expired, revoked, or wrong scope); run: publisher-cli login")

// Client uploads to one store origin.
type Client struct {
	StoreURL string
	// TokenFunc returns a fresh write-scoped app token (refreshing via
	// deviceSign when needed). Called once per Publish.
	TokenFunc func(ctx context.Context) (string, error)
	HTTP      *http.Client
	Timeout   time.Duration
}

// PublishRequest carries one upload.
type PublishRequest struct {
	ArtifactPath    string
	AttestationJSON []byte
	// Create-mode fields (only when ProjectID is empty):
	ProjectID  string
	Name       string
	Slug       string
	CategoryID string
	// Update-mode: ProjectID set, fields above ignored except name.
	// RotateSigningKey replaces the store-bound signing key for this
	// account (only accepted while authenticated via the device
	// credential; the store records the rotation).
	RotateSigningKey bool
}

// PublishResult is the store's JSON response.
type PublishResult struct {
	Project struct {
		ID           string `json:"id"`
		Slug         string `json:"slug"`
		ReleaseFiles []any  `json:"releaseFiles"`
	} `json:"project"`
	Username       string          `json:"username,omitempty"`
	AttestationSHA string          `json:"attestation_sha256,omitempty"`
	URL            string          `json:"url,omitempty"`
	ScanID         string          `json:"scan_id,omitempty"`
	ScanStatus     string          `json:"scan_status,omitempty"`
	Raw            json.RawMessage `json:"-"`
}

// Publish uploads artifact + attestation. Retries once on network/5xx
// with the token refreshed between attempts; never retries 4xx.
func (c *Client) Publish(ctx context.Context, req PublishRequest) (*PublishResult, error) {
	if c.TokenFunc == nil {
		return nil, fmt.Errorf("uploader: no token source configured (run publisher-cli login)")
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Minute
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		token, err := c.TokenFunc(ctx)
		if err != nil {
			return nil, fmt.Errorf("get store token: %w", err)
		}
		res, retryable, err := c.publishOnce(ctx, token, req)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, fmt.Errorf("upload failed after retry: %w", lastErr)
}

func (c *Client) publishOnce(ctx context.Context, token string, req PublishRequest) (*PublishResult, bool, error) {
	body, contentType, err := buildMultipart(req)
	if err != nil {
		return nil, false, err
	}
	url := strings.TrimRight(c.StoreURL, "/") + PublishPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	httpReq.Header.Set("Content-Type", contentType)
	httpReq.Header.Set(TokenHeader, token)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "publisher-cli")

	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: c.Timeout}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, true, fmt.Errorf("POST %s: %w", PublishPath, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		var out PublishResult
		if err := json.Unmarshal(respBody, &out); err != nil {
			return nil, false, fmt.Errorf("store returned invalid JSON (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		out.Raw = respBody
		return &out, false, nil
	case http.StatusTooEarly, http.StatusUpgradeRequired:
		return nil, false, ErrVersionTooOld
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, fmt.Errorf("%w (HTTP %d): %s", ErrUnauthorized, resp.StatusCode, serverError(respBody))
	default:
		retryable := resp.StatusCode >= 500
		return nil, retryable, fmt.Errorf("store rejected upload (HTTP %d): %s", resp.StatusCode, serverError(respBody))
	}
}

func serverError(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err == nil && e.Error != "" {
		return e.Error
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func buildMultipart(req PublishRequest) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	artFile, err := os.Open(req.ArtifactPath)
	if err != nil {
		return nil, "", fmt.Errorf("open artifact: %w", err)
	}
	defer artFile.Close()
	part, err := w.CreateFormFile("files", artifactName(req.ArtifactPath))
	if err != nil {
		return nil, "", err
	}
	if _, err := io.Copy(part, artFile); err != nil {
		return nil, "", fmt.Errorf("read artifact: %w", err)
	}

	attPart, err := w.CreateFormFile("attestation", "scan-attestation.json")
	if err != nil {
		return nil, "", err
	}
	if _, err := attPart.Write(req.AttestationJSON); err != nil {
		return nil, "", err
	}

	// The artifact must be a .citrs package for the store (see
	// citrs-package validation server-side). Raw payloads are wrapped
	// by the citrs packer before publish; the CLI still uploads them
	// under the same field so the server produces its canonical error.
	fields := map[string]string{}
	if req.ProjectID != "" {
		fields["projectId"] = req.ProjectID
	}
	if req.Name != "" {
		fields["name"] = req.Name
	}
	if req.Slug != "" {
		fields["slug"] = req.Slug
	}
	if req.CategoryID != "" {
		fields["categoryId"] = req.CategoryID
	}
	if req.RotateSigningKey {
		fields["rotateSigningKey"] = "1"
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

func artifactName(path string) string {
	base := path
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	return base
}
