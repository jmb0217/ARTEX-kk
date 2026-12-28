package sectsync

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestAPIClientCreateVulOrderSignsAndParses(t *testing.T) {
	const appID = "S-TEST-APP"
	const appSecret = "test-secret-value"
	var gotPath, gotMethod, gotContentType, gotAppID, gotTimestamp, gotNonce, gotSignature string
	var gotAuth, gotToken string
	var rawBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAppID = r.Header.Get("X-AppId")
		gotTimestamp = r.Header.Get("X-Timestamp")
		gotNonce = r.Header.Get("X-Nonce")
		gotSignature = r.Header.Get("X-Signature")
		gotAuth = r.Header.Get("Authorization")
		gotToken = r.Header.Get("Token")
		rawBody, _ = io.ReadAll(r.Body)

		// Independently recompute the documented HMAC signature over raw bytes.
		sum := sha256.Sum256(rawBody)
		base := appID + "\n" + gotTimestamp + "\n" + gotNonce + "\n" + hex.EncodeToString(sum[:])
		mac := hmac.New(sha256.New, []byte(appSecret))
		mac.Write([]byte(base))
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if gotSignature != wantSig {
			t.Errorf("signature mismatch: got %q want %q", gotSignature, wantSig)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"操作成功","data":{
			"orderId":1716196,"subOrderCount":2,"status":1,
			"subOrders":[
				{"id":187,"subId":"2137379796927660034","name":"[HIGH] 子单1"},
				{"id":188,"subId":"2137379796927660035","name":"[MEDIUM] 子单2"}
			]
		}}`))
	}))
	defer srv.Close()

	payload := APIOrderPayload{
		Category:          2,
		OrderName:         "example.com系统存在安全漏洞",
		Source:            2,
		PrincipalID:       "19012157",
		Priority:          2,
		SystemPrincipalID: "19012157",
		CreatorID:         "23001056",
		CreatorName:       "下发者",
		AttachmentName:    "",
		FileID:            "",
		SubOrders: []APISubOrder{
			{
				Name:             "[HIGH] 子单1",
				VulClassify:      "WEB漏洞",
				Level:            2,
				IP:               "example.com",
				AssetName:        "example.com",
				ScannerTypes:     "自测发现",
				IssueDescription: "desc1",
				IssueSolution:    "fix1",
				Remark:           "poc1",
			},
			{
				Name:             "[MEDIUM] 子单2",
				VulClassify:      "WEB漏洞",
				Level:            3,
				IP:               "example.com",
				AssetName:        "example.com",
				ScannerTypes:     "自测发现",
				IssueDescription: "desc2",
				IssueSolution:    "fix2",
				Remark:           "poc2",
			},
		},
	}
	client := NewAPIClient(srv.URL+"/", appID, appSecret)
	result, err := client.CreateVulOrder(context.Background(), payload)
	if err != nil {
		t.Fatalf("CreateVulOrder: %v", err)
	}
	if gotPath != "/api/v1/order/manual/vulOrderCreate" || gotMethod != http.MethodPost {
		t.Fatalf("path/method = %s %s", gotMethod, gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if gotAppID != appID {
		t.Errorf("X-AppId = %q", gotAppID)
	}
	if !regexp.MustCompile(`^\d{13}$`).MatchString(gotTimestamp) {
		t.Errorf("X-Timestamp not 13-digit ms: %q", gotTimestamp)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(gotNonce) {
		t.Errorf("X-Nonce not 32 lowercase hex: %q", gotNonce)
	}
	if gotSignature == "" {
		t.Error("missing X-Signature")
	}
	if gotAuth != "" || gotToken != "" {
		t.Errorf("API mode must not send page JWT headers: Authorization=%q Token=%q", gotAuth, gotToken)
	}

	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		t.Fatalf("decode sent body: %v", err)
	}
	if body["source"] != float64(2) || body["priority"] != float64(2) || body["category"] != float64(2) {
		t.Errorf("numeric fields wrong: %v", body)
	}
	if body["creatorId"] != "23001056" || body["creatorName"] != "下发者" {
		t.Errorf("creator fields wrong: %v", body)
	}
	if body["principalId"] != "19012157" || body["systemPrincipalId"] != "19012157" {
		t.Errorf("principal fields wrong: %v", body)
	}
	if _, ok := body["fileId"].(string); !ok {
		t.Errorf("fileId should be string per aggregate script, got %T", body["fileId"])
	}
	subs, ok := body["subOrders"].([]any)
	if !ok || len(subs) != 2 {
		t.Fatalf("subOrders = %#v", body["subOrders"])
	}
	sub := subs[0].(map[string]any)
	if sub["level"] != float64(2) || sub["ip"] != "example.com" || sub["assetName"] != "example.com" {
		t.Errorf("suborder payload wrong: %v", sub)
	}
	if _, ok := sub["fileId"].(string); !ok {
		t.Errorf("suborder fileId should be string, got %T", sub["fileId"])
	}

	if result.OrderID != "1716196" || result.SubOrderCount != 2 || result.Status != "1" {
		t.Errorf("result = %+v", result)
	}
	if len(result.SubOrders) != 2 || result.SubOrders[0].ID != "187" || result.SubOrders[1].SubID != "2137379796927660035" {
		t.Errorf("suborder identities = %+v", result.SubOrders)
	}
}

func TestAPIClientErrors(t *testing.T) {
	t.Run("business code error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"code":500,"message":"token invalid"}`))
		}))
		defer srv.Close()
		_, err := NewAPIClient(srv.URL, "app", "secret").CreateVulOrder(context.Background(), APIOrderPayload{})
		if err == nil || !strings.Contains(err.Error(), "token invalid") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("missing order id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"code":200,"data":{"subOrderCount":0}}`))
		}))
		defer srv.Close()
		_, err := NewAPIClient(srv.URL, "app", "secret").CreateVulOrder(context.Background(), APIOrderPayload{})
		if err == nil || !strings.Contains(err.Error(), "工单 id") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("incomplete config", func(t *testing.T) {
		_, err := NewAPIClient("", "app", "secret").CreateVulOrder(context.Background(), APIOrderPayload{})
		if err == nil || !strings.Contains(err.Error(), "配置不完整") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestAPIClientAcceptsStringIDsAndMissingSuborderList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":200,"data":{"orderId":"1716197","subOrderCount":"3","status":"1"}}`))
	}))
	defer srv.Close()
	result, err := NewAPIClient(srv.URL, "app", "secret").CreateVulOrder(context.Background(), APIOrderPayload{})
	if err != nil {
		t.Fatalf("CreateVulOrder: %v", err)
	}
	if result.OrderID != "1716197" || result.SubOrderCount != 3 {
		t.Fatalf("result = %+v", result)
	}
}
