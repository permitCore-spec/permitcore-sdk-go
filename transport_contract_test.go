package permitcore

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedTransportContract(t *testing.T) {
	raw, err := os.ReadFile(testVectorPath("http-contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Cases []struct {
			Name, Operation, Body, Location, NonceBody string
			Statuses, NonceStatuses                    []int
			MaxRetries                                 *int
			ExpectedRequests, ExpectedNonceRequests    int
			ExpectedSuccess, ExpectedOffline           bool
			ExpectedErrorCode                          string
		} `json:"transportCases"`
	}
	if err = json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	if len(contract.Cases) == 0 {
		t.Fatal("Missing transport vectors")
	}
	for _, v := range contract.Cases {
		t.Run(v.Name, func(t *testing.T) {
			var posts, nonces, redirects atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/redirect-target" {
					redirects.Add(1)
				}
				statuses, body, index := v.Statuses, v.Body, int32(0)
				if r.URL.Path == "/api/v1/nonce" {
					index = nonces.Add(1) - 1
					statuses = v.NonceStatuses
					if len(statuses) == 0 {
						statuses = []int{200}
					}
					body = v.NonceBody
					if body == "" {
						body = `{"nonce":"qa-nonce"}`
					}
				} else {
					index = posts.Add(1) - 1
				}
				if int(index) >= len(statuses) {
					index = int32(len(statuses) - 1)
				}
				if v.Location != "" {
					w.Header().Set("Location", v.Location)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(statuses[index])
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()
			c := New(server.URL, Options{DisableOfflineCache: true, MaxRetries: v.MaxRetries})
			var license *LicenseResult
			var floating *FloatingSession
			var success bool
			switch v.Operation {
			case "validate":
				license = c.Validate("QA-TRANSPORT-KEY", "", "")
			case "activate":
				license = c.Activate("QA-TRANSPORT-KEY", "qa-device", "", "", "")
			case "checkout":
				floating = c.Checkout("QA-TRANSPORT-KEY", "qa-device", "")
			case "heartbeat":
				floating = c.Heartbeat("qa-token")
			case "meter":
				success = c.Meter("QA-TRANSPORT-KEY", "qa_export", 1, nil)
			case "deactivate":
				success = c.Deactivate("qa-tenant", "QA-TRANSPORT-KEY", "11111111-2222-3333-4444-555555555555")
			case "checkin":
				success = c.TryCheckin("qa-token")
			default:
				t.Fatal("Unknown transport operation")
			}
			if license != nil {
				success = license.IsValid
				if license.ErrorCode != v.ExpectedErrorCode || license.IsOffline != v.ExpectedOffline {
					t.Errorf("License result: %+v", license)
				}
			}
			if floating != nil {
				success = floating.Success
			}
			if success != v.ExpectedSuccess {
				t.Errorf("success=%t want %t", success, v.ExpectedSuccess)
			}
			if posts.Load() != int32(v.ExpectedRequests) || nonces.Load() != int32(v.ExpectedNonceRequests) || redirects.Load() != 0 {
				t.Errorf("Requests posts=%d nonces=%d redirects=%d", posts.Load(), nonces.Load(), redirects.Load())
			}
		})
	}
}

func TestTransportConfigurationAndTimeout(t *testing.T) {
	c := New("https://sdk.example.invalid")
	if c.httpClient.Timeout != 10*time.Second || c.maxRetries != 2 {
		t.Fatal("Incorrect defaults")
	}
	for _, retries := range []int{-1, 6} {
		t.Run("invalid retries", func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("Expected rejected configuration")
				}
			}()
			New("https://sdk.example.invalid", Options{MaxRetries: &retries})
		})
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, `{"isValid":true}`)
	}))
	defer server.Close()
	retries := 0
	c = New(server.URL, Options{DisableOfflineCache: true, Timeout: 100 * time.Millisecond, MaxRetries: &retries})
	result := c.Validate("QA-TRANSPORT-KEY", "", "")
	if result.IsValid || result.ErrorCode != "RequestFailed" || requests.Load() != 1 {
		t.Errorf("Timeout result=%+v requests=%d", result, requests.Load())
	}
}

func TestSharedCreditWireContract(t *testing.T) {
	raw, err := os.ReadFile(testVectorPath("http-contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Credits struct {
			Cases []struct {
				Name, Operation, Body, Path, ExpectedReference, ExpectedExpiresAt string
				Request                                                           map[string]any
				Status                                                            int
				TruncatedBody                                                     bool
				ExpectedAllowed                                                   bool
				ExpectedErrorCode                                                 *string
				ExpectedAmounts                                                   map[string]string
				Expected                                                          *struct {
					Replayed     bool
					PeriodEndsAt *string
				}
			} `json:"cases"`
		} `json:"credits"`
	}
	if err = json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	for _, v := range contract.Credits.Cases {
		t.Run(v.Name, func(t *testing.T) {
			type request struct{ method, path, key, body string }
			captures := make(chan request, 4)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				captures <- request{r.Method, r.URL.RequestURI(), r.Header.Get("X-Api-Key"), string(body)}
				w.Header().Set("Content-Type", "application/json")
				if v.TruncatedBody {
					w.Header().Set("Content-Length", strconv.Itoa(len(v.Body)+20))
				}
				w.WriteHeader(v.Status)
				_, _ = w.Write([]byte(v.Body))
			}))
			defer server.Close()
			client := New(server.URL, Options{DisableOfflineCache: true})
			consume := v.Operation == "creditConsume"
			var result CreditResult
			post := v.Operation != "creditBalance"
			if v.Operation == "creditGrant" {
				result = client.GrantCredits("QA-CREDIT-KEY", 5, "qa-credit-request-0001", "permit_credits_test_QA_SERVER_ONLY", "qa_render")
			} else if v.Operation == "creditReverse" {
				result = client.ReverseCreditGrant("QA-CREDIT-KEY", "qa-credit-request-0001", "permit_credits_test_QA_SERVER_ONLY")
			} else if v.Operation == "creditReference" {
				reference := client.CreateTopUpReference("QA-CREDIT-KEY", "permit_credits_test_QA_SERVER_ONLY")
				if v.ExpectedReference != "" && (reference.Reference != v.ExpectedReference || reference.ExpiresAt != v.ExpectedExpiresAt) {
					t.Fatalf("bad reference: %+v", reference)
				}
				result = CreditResult{Allowed: reference.Reference != "", ErrorCode: reference.ErrorCode}
			} else if consume {
				result = client.ConsumeCredits("QA-CREDIT-KEY", 5, "qa-credit-request-0001", "permit_credits_test_QA_SERVER_ONLY", "qa_render")
			} else {
				result = client.GetCreditBalance("QA-CREDIT-KEY")
			}

			if result.Allowed != v.ExpectedAllowed {
				t.Fatalf("allowed=%v", result.Allowed)
			}
			code, expected := "", ""
			if result.ErrorCode != nil {
				code = *result.ErrorCode
			}
			if v.ExpectedErrorCode != nil {
				expected = *v.ExpectedErrorCode
			}
			if code != expected {
				t.Fatalf("errorCode=%s, expected %s", code, expected)
			}
			req := <-captures
			if post {
				expectedPath := v.Path
				if expectedPath == "" {
					expectedPath = "/api/v1/credits/consume"
				}
				if req.method != "POST" || req.path != expectedPath || req.key != "permit_credits_test_QA_SERVER_ONLY" {
					t.Fatalf("bad wire: %+v", req)
				}
				var body map[string]any
				expected := v.Request
				if expected == nil {
					expected = map[string]any{"licenseKey": "QA-CREDIT-KEY", "amount": float64(5), "idempotencyKey": "qa-credit-request-0001", "reason": "qa_render"}
				}
				if json.Unmarshal([]byte(req.body), &body) != nil || !reflect.DeepEqual(expected, body) {
					t.Fatalf("bad body: %s", req.body)
				}
			} else if req.method != "GET" || req.path != "/api/v1/credits/balance?licenseKey=QA-CREDIT-KEY" || req.key != "" || req.body != "" {
				t.Fatalf("bad balance: %+v", req)
			}

			if v.ExpectedAmounts != nil {
				if (result.PeriodEndsAt == nil) != (v.Expected.PeriodEndsAt == nil) || result.PeriodEndsAt != nil && *result.PeriodEndsAt != *v.Expected.PeriodEndsAt {
					t.Fatal("period mismatch")
				}
				values := map[string]int64{"remaining": result.Remaining, "allowanceRemaining": result.AllowanceRemaining, "topUpRemaining": result.TopUpRemaining}
				for field, value := range values {
					expected, err := strconv.ParseInt(v.ExpectedAmounts[field], 10, 64)
					if err != nil || expected != value {
						t.Fatalf("%s=%d", field, value)
					}
				}
				if result.Replayed != v.Expected.Replayed {
					t.Fatal("replay mismatch")
				}
			}
		})
	}
}
