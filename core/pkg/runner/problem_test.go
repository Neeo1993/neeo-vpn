package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProblemCategories(t *testing.T) {
	for _, tc := range []struct {
		operation, want string
		err             error
	}{
		{"connection", "dns", &net.DNSError{Err: "name lookup failed", Name: "private.example"}},
		{"connection", "network", errors.New("network is unreachable")},
		{"connection", "authentication", errors.New("authentication failed")},
		{"connection", "platform", errors.New("Разрешение на создание VPN-подключения не предоставлено")},
		{"connection", "configuration", errors.New("invalid config")},
		{"connection", "routing", errors.New("failed to load RULE-SET")},
		{"subscription", "subscription", errors.New("не удалось получить ответ от источника")},
		{"connection", "connection", context.DeadlineExceeded},
		{"update", "update", errors.New("signature mismatch")},
	} {
		p := diagnose(tc.err, tc.operation)
		if p == nil || p.Category != tc.want || p.Stage == "" || p.Hint == "" {
			t.Fatalf("%v => %+v", tc.err, p)
		}
	}
	if diagnose(context.Canceled, "connection") != nil {
		t.Fatal("cancellation became an error prompt")
	}
	if diagnose(errors.New("request failed: context canceled"), "update") != nil {
		t.Fatal("string-wrapped cancellation became an error prompt")
	}
	if p := diagnose(errors.New("dial tcp: context deadline exceeded"), "connection"); p == nil || p.Stage != "Соединение с сервером" {
		t.Fatalf("string-wrapped deadline exceeded misclassified: %+v", p)
	}
	if p := diagnose(errors.New("tls handshake failed"), "configuration"); p == nil || p.Category != "connection" || p.Stage != "Проверка TLS" {
		t.Fatalf("TLS error during profile switch misclassified: %+v", p)
	}
	if p := diagnose(errors.New("загрузка .conf: HTTP 500"), "connection"); p == nil || p.Category != "routing" {
		t.Fatalf(".conf load error during Start misclassified: %+v", p)
	}
	body := map[string]any{}
	addUpdateProblem(body, UpdateInfo{Error: "context canceled"})
	addStatusProblem(body, "context canceled")
	if _, ok := body["update_problem"]; ok {
		t.Fatal("expected update_problem to be omitted on cancellation")
	}
	if _, ok := body["problem"]; ok {
		t.Fatal("expected problem to be omitted on cancellation")
	}
}

func TestProblemPreservesRollbackOutcome(t *testing.T) {
	for msg, want := range map[string]string{
		"Предыдущее подключение восстановлено. Ошибка переключения: timeout":                                   "restored",
		"VPN отключён. Не удалось восстановить предыдущее подключение (timeout). Ошибка переключения: timeout": "rollbackFailed",
	} {
		p := diagnose(errors.New(msg), "connection")
		if p == nil || p.Code != "timeout" || p.DetailCode != want {
			t.Fatalf("lost connection result: %+v", p)
		}
	}
}

func TestProblemDoesNotCopyCredentialsOrAlterConsent(t *testing.T) {
	const private = "https://private.example/path?token=secret"
	issue := diagnose(errors.New("failed to load RULE-SET "+private), "configuration")
	b, _ := json.Marshal(issue)
	if strings.Contains(string(b), "private") || strings.Contains(string(b), "secret") {
		t.Fatal("sensitive diagnostic")
	}
	for _, err := range []error{errChooseFinal, &sourceConsent{}} {
		w := httptest.NewRecorder()
		writeRouteError(w, err, nil)
		if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), `"problem"`) {
			t.Fatal("changed confirmation contract")
		}
	}
}

func TestConnectionProblemReachesWebUI(t *testing.T) {
	m, b := setupSelection(t)
	b.failStarts = 1
	mux := uiMux(m, false)
	for _, req := range []*http.Request{
		httptest.NewRequest("POST", "/api/start", nil),
		httptest.NewRequest("GET", "/api/state?compact=1", nil),
		httptest.NewRequest("GET", "/api/state", nil),
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var response struct {
			Problem *problem
			Error   string
			Status  struct {
				LastError string `json:"last_error"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Problem == nil || response.Problem.Category != "connection" || response.Status.LastError == "" {
			t.Fatalf("missing status or hint for %s", req.URL)
		}
		if req.Method == "POST" && (w.Code != 400 || response.Error == "") {
			t.Fatal("legacy error lost")
		}
	}
}
