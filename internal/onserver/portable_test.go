package onserver

import (
	"crypto/x509"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/handover"
)

func TestPlacesAreReadStrictly(t *testing.T) {
	good := `{"names":["shop.example.com","*.example.com"],"certificate":"/etc/ssl/shop.crt","key":"/etc/ssl/shop.key","unit":"nginx.service","look":"127.0.0.1:443","as":"shop.example.com"}`
	p, err := parsePlace("shop", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if again, err := parsePlace("shop", []byte(p.written())); err != nil || !reflect.DeepEqual(again, p) {
		t.Errorf("%v is read back as %v, %v", p, again, err)
	}
	for _, change := range [][2]string{
		{`"key":"/etc/ssl/shop.key",`, ``},
		{`"unit":"nginx.service",`, ``},
		{`"unit":"nginx.service"`, `"container":"web-1"`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["postfix.service","docker:web"]`},
		{`"unit":"nginx.service"`, `"container":"web","also":["nginx.service"]`},
		{`"unit":"nginx.service"`, `"unit":"postgresql@16-main.service"`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["172.18.0.0/16","fd00:1::/64"]`},
		{`,"look":"127.0.0.1:443","as":"shop.example.com"`, ``},
		{`127.0.0.1:443`, `[::1]:8443`},
		{`"shop.example.com","*.example.com"`, `"intranet"`},
	} {
		said := strings.Replace(good, change[0], change[1], 1)
		if _, err := parsePlace("shop", []byte(said)); err != nil || said == good {
			t.Errorf("refused: %s", said)
		}
	}
	for _, change := range [][2]string{
		{`"names":["shop.example.com","*.example.com"]`, `"names":[]`},
		{`"shop.example.com",`, `"shop.example.com ",`},
		{`"shop.example.com",`, `"SHOP.example.com",`},
		{`"shop.example.com",`, `"../x",`},
		{`/etc/ssl/shop.crt`, `etc/ssl/shop.crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/../shop.crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl//shop.crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/.shop.crt`},
		{`/etc/ssl/shop.crt`, `/shop.crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/shop crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/shop.crt\nReadWritePaths=/`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/%h.crt`},
		{`/etc/ssl/shop.crt`, `/home/me/shop.crt`},
		{`/etc/ssl/shop.crt`, `/root/shop.crt`},
		{`/etc/ssl/shop.crt`, `/proc/self/mem`},
		{`/etc/ssl/shop.crt`, `/tmp/shop.crt`},
		{`/etc/ssl/shop.crt`, `/run/shop.crt`},
		{`/etc/ssl/shop.crt`, `/etc/ssl/shop.key`},
		{`"certificate":"/etc/ssl/shop.crt",`, ``},
		{`nginx.service`, `nginx`},
		{`nginx.service`, `.service`},
		{`nginx.service`, `-H.service`},
		{`nginx.service`, `ngin*.service`},
		{`nginx.service`, `a b.service`},
		{`nginx.service`, `reboot.target`},
		{`"unit":"nginx.service"`, `"container":"-a"`},
		{`"unit":"nginx.service"`, `"container":"a b"`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","container":"web"`},
		{`"unit":"nginx.service"`, `"also":["nginx.service"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["nginx.service"]`},
		{`"unit":"nginx.service"`, `"container":"web","also":["docker:web"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["a.service","a.service"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["postfix"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["docker:-a"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["docker:"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":[""]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","also":["a.service","b.service","c.service","d.service","e.service","f.service"]`},
		{`"unit":"nginx.service"`, `"unit":"nginx.service","networks":["172.18.0.0/16"]`},
		{`"unit":"nginx.service","look":"127.0.0.1:443","as":"shop.example.com"`, `"container":"web","networks":["172.18.0.0/16"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["172.18.0.2/16"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["0.0.0.0/0"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["128.0.0.0/7"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["172.18.0.0"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":["FD00:1::/64"]`},
		{`"unit":"nginx.service"`, `"container":"web","networks":[` + strings.Repeat(`"10.0.0.0/8",`, 16) + `"10.0.0.0/8"]`},
		{`127.0.0.1:443`, `127.0.0.1`},
		{`127.0.0.1:443`, `127.0.0.1:0`},
		{`127.0.0.1:443`, `localhost:443`},
		{`127.0.0.1:443`, `[fe80::1%eth0]:443`},
		{`127.0.0.1:443`, `[0:0::1]:443`},
		{`"look":"127.0.0.1:443",`, ``},
		{`,"as":"shop.example.com"`, ``},
		{`"as":"shop.example.com"`, `"as":"*.example.com"`},
		{`{`, `{"run":"id",`},
		{`}`, `}}`},
		{`}`, `} {}`},
	} {
		said := strings.Replace(good, change[0], change[1], 1)
		if p, err := parsePlace("shop", []byte(said)); err == nil || said == good {
			t.Errorf("taken: %s as %v", said, p)
		}
	}
	for _, name := range []string{"", "..", ".shop", "-shop", "a/b", "Shop", "a..b", "a b"} {
		if _, err := parsePlace(name, []byte(good)); err == nil {
			t.Errorf("a place called %q", name)
		}
	}
}

func TestACertificateCoversTheNamesOfItsPlace(t *testing.T) {
	c := &x509.Certificate{DNSNames: []string{"Shop.example.com", "*.example.com", "intranet"}}
	for name, want := range map[string]bool{
		"shop.example.com": true, "www.example.com": true, "*.example.com": true, "intranet": true,
		"example.com": false, "a.b.example.com": false, "*.b.example.com": false, "*.shop.example.com": false, "com": false,
		"other": false, "shop.example.org": false,
	} {
		if handover.Covers(c, []string{"shop.example.com", name}) != want {
			t.Errorf("%s: not %v", name, want)
		}
	}
}

const nginxDump = `# configuration file /etc/nginx/nginx.conf:
user www-data;
http {
    include /etc/nginx/mime.types; # ssl_certificate /a; ssl_certificate_key /b;
    log_format main '$remote_addr "$request" { ; }';
    include /etc/nginx/sites-enabled/*;
    map $http_upgrade $connection { default upgrade; '' close; }
}

# configuration file /etc/nginx/sites-enabled/shop:
server {
    listen 443 ssl;
    server_name shop.example.com;
    ssl_certificate_key "/etc/ssl/shop.key";
    ssl_certificate /etc/ssl/shop.crt;
    location / { if ($a) { return 301 https://$host${request_uri}; } }
}
server { listen 443 ssl; server_name rel.example.com; ssl_certificate certs/rel.pem; ssl_certificate_key certs/rel.pem; }
server {
    ssl_certificate /etc/ssl/rsa.crt; ssl_certificate_key /etc/ssl/rsa.key;
    ssl_certificate /etc/ssl/ec.crt; ssl_certificate_key /etc/ssl/ec.key;
}
server { ssl_certificate /etc/ssl/$ssl_server_name.crt; ssl_certificate_key /etc/ssl/$ssl_server_name.key; }
server { ssl_certificate /etc/ssl/alone.crt; }
server { ssl_certificate /etc/ssl/engine.crt; ssl_certificate_key engine:pkcs11:1; }
server { ssl_certificate /etc/ssl/shop.crt; ssl_certificate_key /etc/ssl/shop.key; }

# configuration file /etc/nginx/snippets/own.conf:
ssl_certificate /etc/ssl/own.crt;
ssl_certificate_key /etc/ssl/own.key;
`

func TestTheSettingsOfWebServers(t *testing.T) {
	check := func(what string, got []use, want ...use) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, not %q", what, got, want)
		}
	}
	want := []use{{"/etc/ssl/shop.crt", "/etc/ssl/shop.key", ""}, {"/etc/nginx/certs/rel.pem", "", ""},
		{"/etc/ssl/rsa.crt", "/etc/ssl/rsa.key", ""}, {"/etc/ssl/ec.crt", "/etc/ssl/ec.key", ""}, {"/etc/ssl/own.crt", "/etc/ssl/own.key", ""}}
	check("nginx", nginxUses(nginxDump), want...)
	check("nginx, with lines of Windows", nginxUses(strings.ReplaceAll(nginxDump, "\n", "\r\n")), want...)
	check("nginx that says nothing", nginxUses("nginx: [emerg] bind() failed"))
	check("a name with a space", nginxUses("# configuration file /etc/nginx/nginx.conf:\nssl_certificate '/etc/ssl/a b.crt';ssl_certificate_key /etc/ssl/a\\ b.key;"),
		use{"/etc/ssl/a b.crt", "/etc/ssl/a b.key", ""})

	check("nginx with one for all", nginxUses("# configuration file /etc/nginx/nginx.conf:\nhttp { ssl_certificate /etc/ssl/all.crt; server { ssl_certificate /etc/ssl/a.crt; ssl_certificate_key /etc/ssl/a.key; } ssl_certificate_key /etc/ssl/all.key; }"),
		use{"/etc/ssl/a.crt", "/etc/ssl/a.key", ""}, use{"/etc/ssl/all.crt", "/etc/ssl/all.key", ""})

	files := apacheFiles("Included configuration files:\n  (*) /etc/apache2/apache2.conf\n    (146) /etc/apache2/mods-enabled/ssl.conf\n    (225) /etc/apache2/sites-enabled/shop.conf\r\n    (225) /etc/apache2/sites-enabled/shop.conf\nSyntax OK\n")
	if want := []string{"/etc/apache2/apache2.conf", "/etc/apache2/mods-enabled/ssl.conf", "/etc/apache2/sites-enabled/shop.conf"}; !slices.Equal(files, want) {
		t.Errorf("Apache reads %q", files)
	}
	check("Apache", apacheUses("/etc/apache2", `
# SSLCertificateFile /etc/ssl/no.crt
<VirtualHost *:443>
	ServerName shop.example.com
	SSLCertificateFile "/etc/ssl/shop.crt"
	sslcertificatekeyfile \
		/etc/ssl/shop.key
</VirtualHost>
<VirtualHost *:443>
	SSLCertificateFile ssl/both.pem
</VirtualHost>
<VirtualHost *:443>
	SSLCertificateFile ${CERTS}/a.pem
	SSLCertificateKeyFile ${CERTS}/a.key
</VirtualHost>
<VirtualHost *:443>
	SSLCertificateFile /etc/ssl/b.pem
	SSLCertificateKeyFile ${CERTS}/b.key
</VirtualHost>
`), use{"/etc/ssl/shop.crt", "/etc/ssl/shop.key", ""}, use{"/etc/apache2/ssl/both.pem", "", ""})

	check("Apache with one more file", apacheUses("/etc/apache2", `
<VirtualHost *:443>
	SSLCertificateFile /etc/ssl/a.pem
	SSLCertificateChainFile below.pem
</VirtualHost>
<VirtualHost *:443>
	SSLCertificateFile /etc/ssl/b.pem
</VirtualHost>
<VirtualHost *:443>
	SSLCertificateFile /etc/ssl/c.pem
	SSLCertificateChainFile ${CERTS}/below.pem
</VirtualHost>
`), use{"/etc/ssl/a.pem", "", "/etc/apache2/below.pem"}, use{"/etc/ssl/b.pem", "", ""}, use{"/etc/ssl/c.pem", "", "?"})
	check("Apache with one for all", apacheUses("/etc/apache2", `
<VirtualHost *:443>
	SSLCertificateFile /etc/ssl/a.pem
</VirtualHost>
SSLCertificateChainFile /etc/ssl/below.pem
`), use{"/etc/ssl/a.pem", "", "/etc/ssl/below.pem"})

	check("HAProxy", haproxyUses(`
global
	crt-base /etc/haproxy/certs
frontend web
	bind :80
	bind :443 ssl crt shop.pem crt /etc/ssl/other.pem alpn h2 # crt /etc/no.pem
	bind :8443 ssl crt "/etc/haproxy/all" crt
	server a 10.0.0.1:443 ssl crt /etc/client.pem
`), use{"/etc/haproxy/certs/shop.pem", "", ""}, use{"/etc/ssl/other.pem", "", ""}, use{"/etc/haproxy/all", "", ""})
}

func FuzzSettings(f *testing.F) {
	f.Add(nginxDump)
	f.Add("# configuration file /a:\n'\\")
	f.Add("(1) /a\nSSLCertificateFile a\nbind a crt")
	f.Fuzz(func(t *testing.T, text string) {
		for _, all := range [][]use{nginxUses(text), nginxUses("# configuration file /etc/nginx/nginx.conf:\n" + text), apacheUses("/etc/apache2", text), haproxyUses(text)} {
			for _, u := range all {
				if u.certificate == "" || u.certificate[0] != '/' || u.key != "" && u.key[0] != '/' {
					t.Errorf("%q", u)
				}
			}
		}
		apacheFiles(text)
	})
}

func FuzzPlace(f *testing.F) {
	f.Add([]byte(`{"names":["shop.example.com"],"certificate":"/etc/ssl/shop.crt","key":"/etc/ssl/shop.key","unit":"nginx.service","look":"127.0.0.1:443","as":"shop.example.com"}`))
	f.Add([]byte(`{"names":["a"],"certificate":"/etc/a/a","container":"web","also":[],"networks":[]}`))
	f.Add([]byte(`{"names":["a"],"certificate":"/etc/a/a","container":"web","look":"10.1.1.1:443","as":"a","networks":["172.18.0.0/16"]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parsePlace("shop", data)
		if err != nil {
			return
		}
		again, err := parsePlace("shop", []byte(p.written()))
		if err != nil || !reflect.DeepEqual(again, p) {
			t.Errorf("%v is read back as %v, %v", p, again, err)
		}
		if said := fmt.Sprint(p.files(), p.folders(), p.Unit, p.Container, p.Look, p.Networks); strings.ContainsAny(said, "\n\r%\\\"'") {
			t.Errorf("a unit would hold %q", said)
		}
	})
}
