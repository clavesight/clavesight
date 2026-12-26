package serviceconf

import (
	"slices"
	"testing"
)

func TestTraefikLabelNames(t *testing.T) {
	got := TraefikLabelNames([]map[string]string{
		{"traefik.enable": "true", "traefik.http.routers.shop.rule": "Host(`shop.example.com`) && PathPrefix(`/basket`)"},
		{"traefik.http.routers.a.rule": "Host(`b.example.com`) || Host(`a.example.com`)", "traefik.tcp.routers.db.rule": "HostSNI(`db.example.com`)"},
		{"traefik.http.routers.again.rule": `Host("shop.example.com", "old.example.com")`},
		{"traefik.enable": "False", "traefik.http.routers.off.rule": "Host(`off.example.com`)"},
		{"traefik.http.routers.any.rule": "PathPrefix(`/`)"},
	})
	want := []string{"a.example.com", "b.example.com", "db.example.com", "old.example.com", "shop.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestIsTraefikLabel(t *testing.T) {
	for name, want := range map[string]bool{
		"traefik.http.routers.shop.rule": true, "Traefik.HTTP.Routers.shop.Rule": true, "traefik.tcp.routers.db.rule": true, "traefik.enable": true,
		"traefik.http.middlewares.auth.basicauth.users": false, "traefik.http.routers.shop.tls": false, "traefik.http.routers.shop.rulesyntax": false,
		"x.traefik.enable": false, "maintainer": false,
	} {
		if got := IsTraefikLabel(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
