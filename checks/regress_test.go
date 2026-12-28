package checks

import (
	"context"
	"errors"
	"testing"
)

type failingRes struct{}

func (failingRes) Exists(context.Context, string) (bool, error) { return false, errors.New("timeout") }

func TestZoneMatch(t *testing.T) {
	for _, c := range []struct {
		expr string
		want tri
	}{
		{"", always}, {"true", always}, {"false", never}, {"not true", never},
		{`cf.zone.plan eq "ENT"`, always}, {`cf.zone.plan ne "ENT"`, never},
		{`(cf.zone.name in {"a.test" "b.test"}) and cf.zone.plan eq "ENT"`, always},
		{`cf.zone.name ne "a.test"`, never}, {`not cf.zone.name in {"a.test"}`, never}, {`!(cf.zone.name eq "b.test")`, always},
		{`cf.zone.name eq "aa.test"`, never}, {`ends_with(cf.zone.name, ".test")`, always},
		{`cf.zone.name eq "a.test" and http.host eq "x or y"`, depends},
		{`cf.zone.name eq "b.test" && http.host eq "x"`, never},
		{`cf.zone.name eq "b.test" || ip.src in {192.0.2.0/24}`, depends},
		{`http.request.uri.path matches r#"^/(a|b)" and"#`, depends}, {`true xor cf.zone.name eq "a.test"`, depends},
		{`(true`, always}, {`true) and false`, depends},
	} {
		if got := zoneMatch(c.expr, "a.test", "Enterprise Website"); got != c.want {
			t.Errorf("%s: want %d, got %d", c.expr, c.want, got)
		}
	}
}

func TestBroadExpr(t *testing.T) {
	for e, want := range map[string]bool{
		"true": true, `http.host eq "a.test"`: true, `ip.src.country eq "TR"`: true, `not ip.src.country in {"TR"}`: true,
		`ip.geoip.asnum eq 9121`: true, `ip.src.asnum in {9121}`: true, `ip.src in {192.0.2.1}`: false, `ip.src eq 192.0.2.1`: false,
		`not ip.src in $office`: true, `ip.src ne 192.0.2.1`: true, `http.request.uri.path eq "/hook"`: false,
		`not http.request.uri.path contains "/admin"`: true, `http.host eq "a.test" and http.request.uri.path eq "/hook"`: false,
		`ip.src eq 192.0.2.1 or http.host eq "a.test"`: true, `ip.src in $a and not http.request.uri.path contains "/x"`: false,
	} {
		if broadExpr(e) != want {
			t.Errorf("%s: want broad=%v", e, want)
		}
	}
}

func TestDNSAndMailRegressions(t *testing.T) {
	mx := Record{Type: "MX", Name: "a.test", Content: "mx.a.test"}
	txt := func(name, v string) Record { return Record{Type: "TXT", Name: name, Content: v} }
	for _, c := range []struct {
		name, id string
		dns      []Record
		res      Resolver
		want     Status
	}{
		{"all lookups fail", "DNS-01", []Record{{Type: "NS", Name: "s.a.test", Content: "ns1.x.net"}}, failingRes{}, Unknown},
		{"no all", "MAIL-01", []Record{mx, txt("a.test", "v=spf1 include:x.com")}, nil, Partial},
		{"redirect", "MAIL-01", []Record{mx, txt("a.test", "v=spf1 redirect=_spf.x.com")}, nil, Unknown},
		{"plain all", "MAIL-01", []Record{mx, txt("a.test", "v=spf1 all")}, nil, Fail},
		{"soft fail", "MAIL-01", []Record{mx, txt("a.test", "v=spf1 mx ~all")}, nil, Pass},
		{"sp=none", "MAIL-02", []Record{mx, txt("_dmarc.a.test", "v=DMARC1; p=reject; sp=none")}, nil, Partial},
		{"pct", "MAIL-02", []Record{mx, txt("_dmarc.a.test", "v=DMARC1; p=reject; pct=1")}, nil, Partial},
		{"full reject", "MAIL-02", []Record{mx, txt("_dmarc.a.test", "v=DMARC1; p=reject; pct=100")}, nil, Pass},
		{"two records", "MAIL-02", []Record{mx, txt("_dmarc.a.test", "v=DMARC1; p=reject"), txt("_dmarc.a.test", "v=DMARC1; p=none")}, nil, Fail},
		{"hosted DMARC", "MAIL-02", []Record{mx, {Type: "CNAME", Name: "_dmarc.a.test", Content: "a.vendor.com"}}, nil, Unknown},
	} {
		for _, r := range Zone(context.Background(), ZoneInput{Name: "a.test", DNS: c.dns}, c.res) {
			if r.Control == c.id && r.Status != c.want {
				t.Errorf("%s: want %s, got %s (%s)", c.name, c.want, r.Status, r.Evidence)
			}
		}
	}
}
