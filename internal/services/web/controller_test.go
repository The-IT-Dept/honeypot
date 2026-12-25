package web

import (
	"net/http"
	"strings"
	"testing"
)

// The controllers answer to names of their own, and nothing else of the site is there under those.
func TestControllerNames(t *testing.T) {
	b := open(t)
	for _, host := range []string{"bmc.example.com", "idrac.example.com", "gpu1-ilo.example.com", "ipmi.example.com"} {
		b.host = host
		r := b.get("/redfish/v1/")
		if r.StatusCode != http.StatusOK || !strings.Contains(r.body, "ServiceRoot") {
			t.Errorf("%s: %d %.300s", host, r.StatusCode, r.raw)
		}
		if r = b.get("/"); r.StatusCode >= 400 {
			t.Errorf("%s: front page %d", host, r.StatusCode)
		}
		if r = b.get("/wp-login.php"); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: WordPress is there: %d", host, r.StatusCode)
		}
	}
	b.host = "www.example.com"
	if r := b.get("/redfish/v1/"); strings.Contains(r.body, "ServiceRoot") {
		t.Error("the site has a Redfish API")
	}
}
