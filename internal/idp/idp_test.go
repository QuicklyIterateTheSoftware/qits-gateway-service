package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTokenIsCachedAndRenewedAfterA401(t *testing.T) {
	var mints atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/idp/token":
			id, secret, ok := r.BasicAuth()
			_ = r.ParseForm()
			if !ok || id != "dev-qits-gateway" || secret != "s3cret" || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("audience") != "qits-platform" {
				http.Error(w, "bad", 401)
				return
			}
			n := mints.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"t` + string(rune('0'+n)) + `","expires_in":300}`))
		case "/api":
			if r.Header.Get("Authorization") != "Bearer t2" {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	s := &Source{URL: srv.URL + "/idp", ClientID: "dev-qits-gateway", ClientSecret: "s3cret"}
	for range 3 {
		tok, err := s.Token(context.Background())
		if err != nil || tok != "t1" {
			t.Fatalf("token %q, %v", tok, err)
		}
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, srv.URL+"/api", strings.NewReader("{}"))
	resp, err := s.Do(http.DefaultClient, req)
	if err != nil || resp.StatusCode != 204 || mints.Load() != 2 {
		t.Fatalf("after the 401: %v %v, %d mints", resp, err, mints.Load())
	}
}

func TestMintRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	s := &Source{URL: srv.URL + "/idp", ClientID: "a", ClientSecret: "b"}
	if _, err := s.Token(context.Background()); err == nil {
		t.Fatal("a refused mint gave a token")
	}
}
