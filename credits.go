package permitcore

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CreditResult is online-only. Credit operations never write a license/offline cache.
type CreditResult struct {
	Allowed            bool    `json:"allowed"`
	Remaining          int64   `json:"remaining"`
	AllowanceRemaining int64   `json:"allowanceRemaining"`
	TopUpRemaining     int64   `json:"topUpRemaining"`
	PeriodEndsAt       *string `json:"periodEndsAt"`
	Replayed           bool    `json:"replayed"`
	ErrorCode          *string `json:"errorCode"`
}

func creditFailure(code string) CreditResult { return CreditResult{ErrorCode: &code} }

func (c *Client) GetCreditBalance(licenseKey string) CreditResult {
	return c.creditRequest("api/v1/credits/balance?licenseKey="+url.QueryEscape(licenseKey), nil, "")
}

// ConsumeCredits belongs on a backend/dedicated server. Never embed apiKey in a shipped client.
func (c *Client) ConsumeCredits(licenseKey string, amount int64, idempotencyKey string, apiKey string, reason ...string) CreditResult {
	if apiKey == "" || strings.ContainsAny(apiKey, "\r\n") || len(reason) > 1 {
		return creditFailure("invalid_request")
	}
	body := map[string]any{"licenseKey": licenseKey, "amount": amount, "idempotencyKey": idempotencyKey}
	if len(reason) == 1 && reason[0] != "" {
		body["reason"] = reason[0]
	}
	return c.creditRequest("api/v1/credits/consume", body, apiKey)
}

func (c *Client) creditRequest(path string, body map[string]any, apiKey string) CreditResult {
	method := http.MethodGet
	var encoded []byte
	if body != nil {
		method = http.MethodPost
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return creditFailure("invalid_request")
		}
	}
	req, err := http.NewRequest(method, c.baseURL+"/"+path, bytes.NewReader(encoded))
	if err != nil {
		return creditFailure("invalid_request")
	}
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", apiKey)
	}
	var data struct {
		Allowed            *bool   `json:"allowed"`
		Remaining          *int64  `json:"remaining"`
		AllowanceRemaining *int64  `json:"allowanceRemaining"`
		TopUpRemaining     *int64  `json:"topUpRemaining"`
		PeriodEndsAt       *string `json:"periodEndsAt"`
		Replayed           bool    `json:"replayed"`
		ErrorCode          *string `json:"errorCode"`
	}
	var raw json.RawMessage
	if err = c.do(req, &raw); err != nil {
		var rejected *httpRejection
		if errors.As(err, &rejected) {
			var failure struct {
				ErrorCode string `json:"errorCode"`
			}
			if json.Unmarshal(rejected.body, &failure) == nil && failure.ErrorCode != "" {
				return creditFailure(failure.ErrorCode)
			}
			return creditFailure("http_error")
		}
		return creditFailure("request_failed")
	}
	if json.Unmarshal(raw, &data) != nil {
		return creditFailure("invalid_response")
	}
	if data.Allowed == nil || data.Remaining == nil || data.AllowanceRemaining == nil || data.TopUpRemaining == nil {
		return creditFailure("invalid_response")
	}
	return CreditResult{*data.Allowed, *data.Remaining, *data.AllowanceRemaining, *data.TopUpRemaining, data.PeriodEndsAt, data.Replayed, data.ErrorCode}
}

// GrantCredits is server-side only; apiKey must have credits:grant or legacy full access.
func (c *Client) GrantCredits(licenseKey string, amount int64, idempotencyKey, apiKey string, reason ...string) CreditResult {
	if apiKey == "" || strings.ContainsAny(apiKey, "\r\n") || len(reason) > 1 {
		return creditFailure("invalid_request")
	}
	body := map[string]any{"licenseKey": licenseKey, "amount": amount, "idempotencyKey": idempotencyKey}
	if len(reason) == 1 {
		body["reason"] = reason[0]
	}
	return c.creditRequest("api/v1/credits/grant", body, apiKey)
}
func (c *Client) ReverseCreditGrant(licenseKey, idempotencyKey, apiKey string) CreditResult {
	if apiKey == "" || strings.ContainsAny(apiKey, "\r\n") {
		return creditFailure("invalid_request")
	}
	return c.creditRequest("api/v1/credits/grant/reverse", map[string]any{"licenseKey": licenseKey, "idempotencyKey": idempotencyKey}, apiKey)
}

type TopUpReferenceResult struct {
	Reference string  `json:"reference"`
	ExpiresAt string  `json:"expiresAt"`
	ErrorCode *string `json:"errorCode"`
}

func referenceFailure(code string) TopUpReferenceResult {
	return TopUpReferenceResult{ErrorCode: &code}
}
func (c *Client) CreateTopUpReference(licenseKey, apiKey string) TopUpReferenceResult {
	if apiKey == "" || strings.ContainsAny(apiKey, "\r\n") {
		return referenceFailure("invalid_request")
	}
	body, _ := json.Marshal(map[string]string{"licenseKey": licenseKey})
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/v1/credits/topup-reference", bytes.NewReader(body))
	if err != nil {
		return referenceFailure("invalid_request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("User-Agent", userAgent)
	var result TopUpReferenceResult
	if err = c.do(req, &result); err != nil {
		var rejected *httpRejection
		if errors.As(err, &rejected) {
			var failure struct {
				ErrorCode string `json:"errorCode"`
			}
			if json.Unmarshal(rejected.body, &failure) == nil && failure.ErrorCode != "" {
				return referenceFailure(failure.ErrorCode)
			}
			return referenceFailure("http_error")
		}
		return referenceFailure("request_failed")
	}
	_, err = time.Parse(time.RFC3339, result.ExpiresAt)
	if len(result.Reference) != 69 || !strings.HasPrefix(result.Reference, "pctu_") || err != nil {
		return referenceFailure("invalid_response")
	}
	if _, err = hex.DecodeString(result.Reference[5:]); err != nil {
		return referenceFailure("invalid_response")
	}
	return result
}
