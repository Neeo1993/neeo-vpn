package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestColdPresetRetry(t *testing.T) {
	for _, tc := range []struct {
		name         string
		retry        bool
		status, want int
	}{
		{"first connection closed", true, 0, 2},
		{"manual", false, 0, 1},
		{"http error", true, 403, 1},
		{"partial", true, 206, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					if tc.status == 0 {
						panic(http.ErrAbortHandler)
					}
					w.WriteHeader(tc.status)
					return
				}
				w.Write([]byte("[Rule]\nFINAL,DIRECT"))
			}))
			defer srv.Close()
			a := accessFor(context.Background(), UserConfig{HTTPApproved: map[string]string{sourceKey("", srv.URL): "test"}})
			got, err := a.fetchProfile(srv.URL, tc.retry)
			if int(calls.Load()) != tc.want || (err == nil) != (tc.want == 2) || (tc.want == 2 && got != "[Rule]\nFINAL,DIRECT") {
				t.Fatalf("calls=%d got=%q error=%v", calls.Load(), got, err)
			}
		})
	}
}
