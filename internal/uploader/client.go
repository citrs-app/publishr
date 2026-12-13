// Package uploader uploads the artifact + signed attestation to the
// citrs store ingestion endpoints, authenticated with the
// x-citrs-app-token write token (deviceSign or OIDC exchange).
//
// Primary flow (v2, quarantine-first): POST /api/desktop/publish/init
// validates auth/rate/replay and returns a presigned R2 PUT URL for
// the quarantine prefix; the CLI streams the artifact directly to R2
// with x-amz-checksum-sha256; POST /api/desktop/publish/commit then
// verifies the attestation against the stored checksum and queues
// the server-side rescan. Nothing is live until the rescan passes.
//
// Fallback: servers without init (404) use the legacy multipart
// POST /api/desktop/publish, streamed through a pipe (no full-body
// buffering in memory on either path).
package uploader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
)

// PublishPath is the legacy ingestion route on the marketplace origin.
const PublishPath = "/api/desktop/publish"

// InitPath / CommitPath are the v2 presigned ingestion routes.
const (
	InitPath   = "/api/desktop/publish/init"
	CommitPath = "/api/desktop/publish/commit"
)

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
	// deviceSign or OIDC exchange when needed). Called once per attempt.
	TokenFunc func(ctx context.Context) (string, error)
	HTTP      *http.Client
	Timeout   time.Duration
}

// PublishRequest carries one upload.
type PublishRequest struct {
	ArtifactPath    string
	AttestationJSON []byte
	// ArtifactSHA256/Size describe the artifact for init. When empty,
	// Publish computes them by streaming the file locally.
	ArtifactSHA256 string
	ArtifactSize   int64
	// Create-mode fields (only when ProjectID is empty):
	ProjectID  string
	Name       string
	Slug       string
	CategoryID string
	// Access requested at promotion time: "public" (default) | "tester".
	Access string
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
	PublishID      string          `json:"publish_id,omitempty"`
	ProjectID      string          `json:"project_id,omitempty"`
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
	if req.ArtifactSHA256 == "" || req.ArtifactSize == 0 {
		sha, size, err := hashArtifact(req.ArtifactPath)
		if err != nil {
			return nil, err
		}
		req.ArtifactSHA256 = sha
		req.ArtifactSize = size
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

func hashArtifact(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash artifact: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: c.Timeout}
}

func (c *Client) publishOnce(ctx context.Context, token string, req PublishRequest) (*PublishResult, bool, error) {
	res, retryable, handled, err := c.publishPresigned(ctx, token, req)
	if handled {
		return res, retryable, err
	}
	// Server without the init endpoint (older deploy): legacy path.
	return c.publishLegacy(ctx, token, req)
}

type initResponse struct {
	PublishID string `json:"publish_id"`
	UploadURL string `json:"upload_url"`
	ProjectID string `json:"project_id"`
	ExpiresAt string `json:"expires_at"`
}

// publishPresigned runs init -> PUT -> commit. handled=false means the
// server has no init endpoint (404/405) and the caller should fall back.
func (c *Client) publishPresigned(ctx context.Context, token string, req PublishRequest) (*PublishResult, bool, bool, error) {
	initBody := map[string]any{
		"sha256":     req.ArtifactSHA256,
		"size":       req.ArtifactSize,
		"projectId":  req.ProjectID,
		"name":       req.Name,
		"slug":       req.Slug,
		"categoryId": req.CategoryID,
		"access":     req.Access,
	}
	initBytes, _ := json.Marshal(initBody)
	url := strings.TrimRight(c.StoreURL, "/") + InitPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(initBytes))
	if err != nil {
		return nil, false, true, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(TokenHeader, token)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "publisher-cli")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return nil, true, true, fmt.Errorf("POST %s: %w", InitPath, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		// continue below
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return nil, false, false, nil // fall back to legacy
	case http.StatusUpgradeRequired, http.StatusTooEarly:
		return nil, false, true, ErrVersionTooOld
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, true, fmt.Errorf("%w (HTTP %d): %s", ErrUnauthorized, resp.StatusCode, serverError(respBody))
	default:
		retryable := resp.StatusCode >= 500
		return nil, retryable, true, fmt.Errorf("store rejected publish init (HTTP %d): %s", resp.StatusCode, serverError(respBody))
	}

	var init initResponse
	if err := json.Unmarshal(respBody, &init); err != nil || init.UploadURL == "" || init.PublishID == "" {
		return nil, false, true, fmt.Errorf("store returned invalid init response (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	// Stream the artifact straight to R2.
	rawDigest, err := hex.DecodeString(req.ArtifactSHA256)
	if err != nil {
		return nil, false, true, fmt.Errorf("artifact sha256 not hex: %w", err)
	}
	artFile, err := os.Open(req.ArtifactPath)
	if err != nil {
		return nil, false, true, fmt.Errorf("open artifact: %w", err)
	}
	defer artFile.Close()
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, init.UploadURL, artFile)
	if err != nil {
		return nil, false, true, err
	}
	putReq.ContentLength = req.ArtifactSize
	putReq.Header.Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(rawDigest))
	putResp, err := c.httpClient().Do(putReq)
	if err != nil {
		return nil, true, true, fmt.Errorf("PUT artifact to R2: %w", err)
	}
	putBody, _ := io.ReadAll(io.LimitReader(putResp.Body, 1<<20))
	putResp.Body.Close()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		retryable := putResp.StatusCode >= 500
		return nil, retryable, true, fmt.Errorf("R2 upload failed (HTTP %d): %s", putResp.StatusCode, strings.TrimSpace(string(putBody)))
	}

	// Commit with the signed attestation.
	commitBody, err := json.Marshal(map[string]any{
		"publish_id":       init.PublishID,
		"attestation":      json.RawMessage(req.AttestationJSON),
		"rotateSigningKey": req.RotateSigningKey,
	})
	if err != nil {
		return nil, false, true, err
	}
	commitReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.StoreURL, "/")+CommitPath, bytes.NewReader(commitBody))
	if err != nil {
		return nil, false, true, err
	}
	commitReq.Header.Set("Content-Type", "application/json")
	commitReq.Header.Set(TokenHeader, token)
	commitReq.Header.Set("Accept", "application/json")
	commitReq.Header.Set("User-Agent", "publisher-cli")
	commitResp, err := c.httpClient().Do(commitReq)
	if err != nil {
		return nil, true, true, fmt.Errorf("POST %s: %w", CommitPath, err)
	}
	defer commitResp.Body.Close()
	commitBytes, _ := io.ReadAll(io.LimitReader(commitResp.Body, 4<<20))
	switch commitResp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted:
		var out PublishResult
		if err := json.Unmarshal(commitBytes, &out); err != nil {
			return nil, false, true, fmt.Errorf("store returned invalid commit JSON (HTTP %d): %s", commitResp.StatusCode, strings.TrimSpace(string(commitBytes)))
		}
		out.Raw = commitBytes
		if out.PublishID == "" {
			out.PublishID = init.PublishID
		}
		if out.ScanID == "" {
			out.ScanID = init.PublishID
		}
		if out.ProjectID == "" {
			out.ProjectID = init.ProjectID
		}
		if out.ScanStatus == "" {
			out.ScanStatus = "pending_scan"
		}
		return &out, false, true, nil
	case http.StatusUpgradeRequired, http.StatusTooEarly:
		return nil, false, true, ErrVersionTooOld
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, true, fmt.Errorf("%w (HTTP %d): %s", ErrUnauthorized, commitResp.StatusCode, serverError(commitBytes))
	default:
		retryable := commitResp.StatusCode >= 500
		return nil, retryable, true, fmt.Errorf("store rejected commit (HTTP %d): %s", commitResp.StatusCode, serverError(commitBytes))
	}
}

func (c *Client) publishLegacy(ctx context.Context, token string, req PublishRequest) (*PublishResult, bool, error) {
	// Streamed multipart via pipe: constant memory on this path too.
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		var writeErr error
		defer func() {
			if cerr := mw.Close(); writeErr == nil {
				writeErr = cerr
			}
			if writeErr != nil {
				pw.CloseWithError(writeErr)
			} else {
				pw.Close()
			}
		}()
		artFile, err := os.Open(req.ArtifactPath)
		if err != nil {
			writeErr = fmt.Errorf("open artifact: %w", err)
			return
		}
		defer artFile.Close()
		part, err := mw.CreateFormFile("files", artifactName(req.ArtifactPath))
		if err != nil {
			writeErr = err
			return
		}
		if _, err := io.Copy(part, artFile); err != nil {
			writeErr = fmt.Errorf("read artifact: %w", err)
			return
		}
		attPart, err := mw.CreateFormFile("attestation", "scan-attestation.json")
		if err != nil {
			writeErr = err
			return
		}
		if _, err := attPart.Write(req.AttestationJSON); err != nil {
			writeErr = err
			return
		}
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
		if req.Access != "" {
			fields["access"] = req.Access
		}
		if req.RotateSigningKey {
			fields["rotateSigningKey"] = "1"
		}
		// Deterministic field order not required server-side; map
		// iteration order is fine for form fields.
		for k, v := range fields {
			if err := mw.WriteField(k, v); err != nil {
				writeErr = err
				return
			}
		}
	}()

	url := strings.TrimRight(c.StoreURL, "/") + PublishPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, pr)
	if err != nil {
		return nil, false, err
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	httpReq.Header.Set(TokenHeader, token)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "publisher-cli")

	resp, err := c.httpClient().Do(httpReq)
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

func artifactName(path string) string {
	base := path
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	return base
}
