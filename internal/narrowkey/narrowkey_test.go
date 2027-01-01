package narrowkey

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	zone   = "example.org"
	shop   = "_acme-challenge.shop.example.org"
	top    = "_acme-challenge.example.org"
	key    = "AKIAIOSFODNN7EXAMPLE"
	secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	app    = "11111111-2222-4333-8444-555555555555"
)

// The two programs as they answer, without an Amazon and an Azure: these lines were
// never tried with the real ones. Each keeps what it is told in a folder.
const aws = `#!/bin/bash
echo "$*" >> "$AT/said"
value() { local want=$1; shift; while [ $# -gt 0 ]; do if [ "$1" = "$want" ]; then printf %s "$2"; return; fi; shift; done; }
user=$(value --user-name "$@")
case "$1 $2" in
"route53 list-hosted-zones-by-name")
  value --query "$@" > "$AT/zone-query"
  printf '%b\n' "$ZONES" ;;
"iam get-user") [ -d "$AT/users/$user" ] ;;
"iam create-user") mkdir -p "$AT/users/$user"; echo '{"User":{}}' ;;
"iam get-user-policy")
  [ -f "$AT/users/$user/policy" ] || { echo "NoSuchEntity" >&2; exit 254; }
  value --query "$@" > "$AT/policy-query"
  grep -o '"[^"]*_acme-challenge[^"]*"' "$AT/users/$user/policy" | tr -d '"' | paste -s ;;
"iam put-user-policy") value --policy-document "$@" > "$AT/users/$user/policy" ;;
"iam get-access-key-last-used") echo someone ;;
"iam create-access-key")
  [ -n "$user" ] && [ -d "$AT/users/$user" ] || { echo "no user is named" >&2; exit 254; }
  [ -z "$FULL" ] || { echo "LimitExceeded" >&2; exit 254; }
  printf '%s\t%s\n' "$KEY" "$SECRET" ;;
*) echo "not known: $*" >&2; exit 2 ;;
esac
`

const az = `#!/bin/bash
echo "$*" >> "$AT/said"
of() { while [ $# -gt 0 ]; do if [ "$1" = -n ]; then printf %s "$2"; return; fi; shift; done; }
case "$*" in
"network dns zone list "*) printf '%b\n' "$ZONES" ;;
"ad sp create-for-rbac "*)
  echo "WARNING: The output includes credentials that you must protect." >&2
  printf '%s\n' "$TENANT" "$KEY" "$SECRET" ;;
"ad sp show --id $KEY "*) echo object-of-the-app ;;
"network dns record-set txt show "*) [ -f "$AT/set $(of "$@")" ] ;;
"network dns record-set txt create "*) : > "$AT/set $(of "$@")" ;;
"role assignment create "*) ;;
*) echo "not known: $*" >&2; exit 2 ;;
esac
`

// run has a shell that is typed into read lines, and returns what it prints. at is
// where the programs keep what they are told.
func run(t *testing.T, at, name, program, lines string, env ...string) (out string, ok bool) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("there is no bash here")
	}
	bin := filepath.Join(at, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, name), []byte(program), 0o700); err != nil { // #nosec G306 -- it is run
		t.Fatal(err)
	}
	// As a paste into a shell does, with its history on.
	c := exec.Command(bash, "--norc", "--noprofile", "-c", `PATH="$PWD/bin:$PATH"; export PATH; set -H; eval "$LINES_GIVEN"`)
	c.Dir = at
	c.Env = append(os.Environ(), append(env, "AT=.", "LINES_GIVEN="+lines)...)
	said, err := c.CombinedOutput()
	return string(said), err == nil
}

func read(t *testing.T, path ...string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// policy is what a user at Amazon may do.
type policy struct {
	Statement []struct {
		Effect    string
		Action    any
		Resource  string
		Condition map[string]map[string][]string
	}
}

func readPolicy(t *testing.T, at, user string) policy {
	t.Helper()
	var p policy
	if err := json.Unmarshal([]byte(read(t, at, "users", user, "policy")), &p); err != nil {
		t.Fatalf("the policy is not JSON: %v", err)
	}
	return p
}

func TestLinesForAmazon(t *testing.T) {
	at := t.TempDir()
	const user, arn = "rootwell-example.org", "arn:aws:route53:::hostedzone/Z0123456789ABC"
	env := []string{`ZONES=/hostedzone/Z0123456789ABC`, "KEY=" + key, "SECRET=" + secret, "FULL="}
	lines, err := Route53(zone, []string{shop}, "")
	if err != nil {
		t.Fatal(err)
	}
	out, ok := run(t, at, "aws", aws, lines, env...)
	if want := "route53 Z0123456789ABC " + key + " " + secret + "\n"; !ok || !strings.HasSuffix(out, "\n"+want) {
		t.Fatalf("the last line is not the one to paste (%v):\n%s", ok, out)
	}
	if got := strings.TrimSpace(read(t, at, "zone-query")); got != "HostedZones[?Name=='example.org.' && Config.PrivateZone==`false`].Id" {
		t.Errorf("the zone is asked for with %s", got)
	}
	hold := func(user string, names ...string) {
		t.Helper()
		p := readPolicy(t, at, user)
		if len(p.Statement) != 2 {
			t.Fatalf("%d statements", len(p.Statement))
		}
		look, write := p.Statement[0], p.Statement[1]
		if look.Effect != "Allow" || look.Resource != arn || !slices.Equal(look.Action.([]any), []any{"route53:GetHostedZone", "route53:ListResourceRecordSets"}) || look.Condition != nil {
			t.Errorf("it may look at %+v", look)
		}
		limits := write.Condition["ForAllValues:StringEquals"]
		if write.Effect != "Allow" || write.Resource != arn || write.Action != "route53:ChangeResourceRecordSets" || len(write.Condition) != 1 || len(limits) != 2 ||
			!slices.Equal(limits["route53:ChangeResourceRecordSetsRecordTypes"], []string{"TXT"}) ||
			!slices.Equal(limits["route53:ChangeResourceRecordSetsNormalizedRecordNames"], names) {
			t.Errorf("it may write %+v", write)
		}
	}
	hold(user, shop)

	// Run again, with another name: the first one stays, and the user is the same.
	lines, _ = Route53(zone, []string{top}, "")
	if out, ok = run(t, at, "aws", aws, lines, env...); !ok {
		t.Fatal(out)
	}
	hold(user, top, shop)
	if n := strings.Count(read(t, at, "said"), "iam create-user"); n != 1 {
		t.Errorf("the user was made %d times", n)
	}
	if got := read(t, at, "policy-query"); got != `PolicyDocument.Statement[1].Condition."ForAllValues:StringEquals"."route53:ChangeResourceRecordSetsNormalizedRecordNames"` {
		t.Errorf("what the user may do is asked with %s", got)
	}

	// A key that is there: its own user may write one more name, and no key is made.
	before := strings.Count(read(t, at, "said"), "create-access-key")
	if err := os.MkdirAll(filepath.Join(at, "users", "someone"), 0o700); err != nil {
		t.Fatal(err)
	}
	lines, err = Route53(zone, []string{shop, top}, key)
	if err != nil {
		t.Fatal(err)
	}
	if out, ok = run(t, at, "aws", aws, lines, env...); !ok || !strings.HasSuffix(out, "Look again.\n") || strings.Contains(out, secret) {
		t.Errorf("%v: %s", ok, out)
	}
	hold("someone", top, shop)
	if said := read(t, at, "said"); strings.Count(said, "create-access-key") != before || !strings.Contains(said, "--access-key-id "+key+" ") {
		t.Errorf("said: %s", said)
	}

	// A zone whose own name is for proofs holds them at any name.
	const inside = "shop._acme-challenge.example.net"
	for range 2 { // and they are still there the second time
		lines, err = Route53("_acme-challenge.example.net", []string{inside}, "")
		if err != nil {
			t.Fatal(err)
		}
		if out, ok = run(t, at, "aws", aws, lines, env...); !ok {
			t.Fatal(out)
		}
		hold("rootwell-_acme-challenge.example.net", inside)
	}

	// Amazon has room for so much and no more: then nothing is changed, and no key made.
	var names []string
	for i := range 42 {
		names = append(names, fmt.Sprintf("_acme-challenge.shop-%02d.example.org", i))
	}
	for n, fits := range map[int]bool{41: true, 42: false} {
		at := t.TempDir()
		lines, _ := Route53(zone, names[:n], "")
		out, ok := run(t, at, "aws", aws, lines, env...)
		if ok != fits || strings.Contains(out, "Anywhere else") == fits || strings.Contains(out, "Paste this") != fits {
			t.Errorf("%d names: %v %s", n, ok, out)
		}
		if _, err := os.Stat(filepath.Join(at, "users", user, "policy")); (err == nil) != fits {
			t.Errorf("%d names: the policy: %v", n, err)
		}
		if fits {
			if size := len(strings.NewReplacer(" ", "", "\n", "").Replace(read(t, at, "users", user, "policy"))); size > 2048 || size < 2000 {
				t.Errorf("%d names are %d characters", n, size)
			}
		}
	}

	// What stops it, and what is said then.
	for name, c := range map[string]struct {
		env  string
		says string
	}{
		"no such zone":       {"ZONES=", "no public zone example.org"},
		"two of them":        {`ZONES=/hostedzone/Z1\t/hostedzone/Z2`, "more than one"},
		"two keys are there": {"FULL=1", "two access keys already"},
	} {
		lines, _ := Route53(zone, []string{shop}, "")
		out, ok := run(t, t.TempDir(), "aws", aws, lines, append(slices.Clone(env), c.env)...)
		if ok || !strings.Contains(out, c.says) || strings.Contains(out, "Paste this") {
			t.Errorf("%s: %v %s", name, ok, out)
		}
	}
}

func TestLinesForAzure(t *testing.T) {
	const id, tenant, pass = "/subscriptions/0a/resourceGroups/web-dns/providers/Microsoft.Network/dnszones/example.org", "99999999-2222-4333-8444-555555555555", "p8Q~aB.cD-eF_gH1iJ2kL3mN4oP5qR6sT7uV8wX9"
	at := t.TempDir()
	env := []string{"ZONES=" + id, "KEY=" + app, "SECRET=" + pass, "TENANT=" + tenant}
	lines, err := Azure(zone, []string{shop, top}, "")
	if err != nil {
		t.Fatal(err)
	}
	out, ok := run(t, at, "az", az, lines, env...)
	if want := "\nazure " + id + " " + tenant + " " + app + " " + pass + "\n"; !ok || !strings.HasSuffix(out, want) {
		t.Fatalf("the last line is not the one to paste (%v):\n%s", ok, out)
	}
	said := read(t, at, "said")
	for _, want := range []string{
		"network dns zone list --query [?name=='example.org'].id --output tsv\n",
		"ad sp create-for-rbac --display-name rootwell-example.org --query [tenant,appId,password] --output tsv\n",
		"network dns record-set txt create -g web-dns -z example.org -n _acme-challenge.shop --ttl 60 --output none\n",
		"role assignment create --assignee-object-id object-of-the-app --assignee-principal-type ServicePrincipal --role DNS Zone Contributor --scope " + id + "/TXT/_acme-challenge.shop --output none\n",
		"role assignment create --assignee-object-id object-of-the-app --assignee-principal-type ServicePrincipal --role DNS Zone Contributor --scope " + id + "/TXT/_acme-challenge --output none\n",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("not said: %s", want)
		}
	}
	if n := strings.Count(said, "role assignment create"); n != 2 {
		t.Errorf("%d roles were given", n)
	}

	// With an application that is there: only the record it lacks, and no secret.
	lines, err = Azure(zone, []string{shop}, app)
	if err != nil {
		t.Fatal(err)
	}
	if out, ok = run(t, at, "az", az, lines, env...); !ok || !strings.HasSuffix(out, "Look again.\n") || strings.Contains(out, pass) {
		t.Errorf("%v: %s", ok, out)
	}
	if again := strings.TrimPrefix(read(t, at, "said"), said); strings.Contains(again, "create-for-rbac") || strings.Contains(again, "txt create") || strings.Count(again, "role assignment create") != 1 {
		t.Errorf("said then: %s", again)
	}

	// A zone that is the record itself.
	lines, _ = Azure(shop, []string{shop}, "")
	if out, ok = run(t, at, "az", az, lines, env...); !ok || !strings.Contains(read(t, at, "said"), "/TXT/@ --output none\n") {
		t.Errorf("%v: %s", ok, out)
	}
	for name, zones := range map[string]string{"no such zone": "ZONES=", "two of them": "ZONES=" + id + `\n` + id} {
		lines, _ := Azure(zone, []string{shop}, "")
		if out, ok := run(t, t.TempDir(), "az", az, lines, append(slices.Clone(env), zones)...); ok || !strings.Contains(out, "or more than one") || strings.Contains(out, "Paste this") {
			t.Errorf("%s: %v %s", name, ok, out)
		}
	}
}

func TestSettingsForAServerOfOnesOwn(t *testing.T) {
	lines := "    grant rootwell name " + shop + ". TXT;\n    grant rootwell name " + top + ". TXT;\n"
	got, err := BIND(zone, []string{shop, top}, false)
	if want := "update-policy {\n" + lines + "};\n"; err != nil || got != want {
		t.Errorf("BIND: %v\n%s", err, got)
	}
	// What is added says nothing of what is there: only where it goes does.
	if got, err := BIND(zone, []string{shop, top}, true); err != nil || got != lines {
		t.Errorf("BIND, one more: %v\n%s", err, got)
	}
	if got, err := Knot(zone, []string{shop, top}, true); err != nil || got != shop+"., "+top+".\n" {
		t.Errorf("Knot, one more: %v\n%s", err, got)
	}
	got, err = Knot(zone, []string{shop, top}, false)
	if want := "update-owner-name: [" + shop + "., " + top + ".]\nzone:\n  - domain: example.org\n    acl: rootwell\n"; err != nil || !strings.HasSuffix(got, want) || !strings.Contains(got, "update-type: TXT\n") || !strings.Contains(got, "update-owner-match: equal\n") {
		t.Errorf("Knot: %v\n%s", err, got)
	}
}

// What goes into lines that a shell runs is held to names: nothing else gets in.
func TestOnlyNamesGetIntoLines(t *testing.T) {
	all := func(zone string, records []string, id string) (texts []string, errs []error) {
		a, errA := Route53(zone, records, id)
		b, errB := Azure(zone, records, id)
		c, errC := BIND(zone, records, id != "")
		d, errD := Knot(zone, records, id != "")
		return []string{a, b, c, d}, []error{errA, errB, errC, errD}
	}
	for _, bad := range []struct {
		zone    string
		records []string
	}{
		{zone, nil}, {"", []string{shop}}, {"org", []string{shop}}, {"example.org; id", []string{shop}}, {"$(id).org", []string{shop}},
		{zone, []string{"_acme-challenge.example.com"}}, {zone, []string{shop, "*.example.org"}}, {zone, []string{"_acme-challenge.`id`.example.org"}},
		{zone, []string{zone}}, {zone, []string{"www.example.org"}}, {zone, []string{top, "shop._acme-challenge.example.org"}}, {"proofs.example.net", []string{"example.org.proofs.example.net"}},
		{zone, []string{"_acme-challenge.a'b.example.org"}}, {zone, []string{"_acme-challenge.a b.example.org"}}, {"Example.org", []string{shop}},
	} {
		for _, id := range []string{"", "A1"} {
			texts, errs := all(bad.zone, bad.records, id)
			for i := range texts {
				if texts[i] != "" || errs[i] == nil {
					t.Errorf("%q %q, %d: %v", bad.zone, bad.records, i, errs[i])
				}
			}
		}
	}
	for _, id := range []string{"$(id)", "AKIA'", "A B", "a;b"} {
		if _, err := Route53(zone, []string{shop}, id); err == nil {
			t.Errorf("Amazon: %q was taken", id)
		}
		if _, err := Azure(zone, []string{shop}, id); err == nil {
			t.Errorf("Azure: %q was taken", id)
		}
	}
	// A shell that is typed into takes these for itself, wherever they stand.
	for _, id := range []string{"", "A1"} {
		texts, _ := all(zone, []string{shop, top}, id)
		for _, text := range texts {
			if strings.ContainsAny(text, "!\t\r") || text == "" {
				t.Errorf("a line has a character the shell takes for itself:\n%s", text)
			}
		}
	}
}

func TestTheNameOfAUserFits(t *testing.T) {
	// Two zones that are alike for longer than a name may be still have a user each: with
	// one for both, the second would take the first one's rights away.
	long := strings.Repeat("a", 40) + "." + strings.Repeat("b", 13) + ".example."
	most := strings.Repeat("a", 51) + ".org"
	seen := map[string]bool{}
	for z, want := range map[string]string{zone: "rootwell-example.org", most: "rootwell-" + most, most + ".uk": "rootwell-" + strings.Repeat("a", 46) + "-",
		long + "org": "rootwell-" + strings.Repeat("a", 40) + "." + strings.Repeat("b", 5) + "-", long + "net": "rootwell-" + strings.Repeat("a", 40) + "." + strings.Repeat("b", 5) + "-",
		strings.Repeat("a", 46) + "." + strings.Repeat("b", 20) + ".org": "rootwell-" + strings.Repeat("a", 46) + "-"} {
		got := name(z)
		cut := strings.HasSuffix(want, "-")
		if len(got) > 64 || cut && (!strings.HasPrefix(got, want) || len(got) != len(want)+8) || !cut && got != want || seen[got] {
			t.Errorf("%s: %s, not %s", z, got, want)
		}
		seen[got] = true
	}
}
