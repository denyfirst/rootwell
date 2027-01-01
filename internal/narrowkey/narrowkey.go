// Package narrowkey writes the lines that make a DNS key which may write the proofs
// of a renewal and nothing else (ADR 0135).
//
// A person pastes them where the domain's DNS is managed: into the shell that Amazon
// and Azure have in the browser, or into the settings of a DNS server of their own.
// There is nothing in them to fill in. Each can be run again, and with one more record
// it leaves those that were there. For a server of one's own, where a person puts the
// text in by hand, there is one for a key that is new and one for what is added.
package narrowkey

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

// ErrInput is a zone or a record that no lines are written for.
var ErrInput = errors.New("narrow key: invalid zone or record")

// check holds what goes into lines a shell reads to the letters of DNS names: none of
// them means anything to a shell. And each record is one for proofs: a key that could
// write at any other would speak for the domain or its mail.
func check(zone string, records []string) error {
	if !dnsname.Record(zone) || len(records) == 0 || slices.ContainsFunc(records, func(r string) bool { return !dnsname.ForProofs(r, zone) }) {
		return ErrInput
	}
	return nil
}

// name is what the user at Amazon and the application at Azure are called. A user's
// name has at most 64 characters there, and no two zones share one.
func name(zone string) string {
	const most = 64
	n := "rootwell-" + zone
	if len(n) <= most {
		return n
	}
	sum := sha256.Sum256([]byte(zone))
	end := "-" + hex.EncodeToString(sum[:])[:8]
	return strings.TrimRight(n[:most-len(end)], "-.") + end
}

func fill(text string, pairs ...string) string { return strings.NewReplacer(pairs...).Replace(text) }

// Route53 are the lines for AWS CloudShell. They end with the one line to paste into
// Rootwell. With the ID of an access key that is there already they let its user write
// records as well, and make no other key.
func Route53(zone string, records []string, accessKey string) (string, error) {
	if check(zone, records) != nil || strings.ContainsFunc(accessKey, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '0' || r > '9') }) {
		return "", ErrInput
	}
	who, end := route53New, route53Key
	if accessKey != "" {
		who, end = route53Old, widened
	}
	proofs := `^_acme-challenge\.`
	if dnsname.IsChallenge(zone) {
		proofs = `\.` // every name there is for proofs
	}
	return fill(route53Head+who+route53Policy+end, "PROOFS", proofs, "ZONE", zone, "RECORDS", strings.Join(records, " "), "USER", name(zone), "ACCESS", accessKey), nil
}

// No line has an exclamation mark or a tab: a shell that is typed into reads the one as
// a word from its history and the other as a question.
const (
	route53Head = `(
set -efu
zone=ZONE
names='RECORDS'
stop() { echo "Nothing more was done: $1" >&2; exit 1; }
id=$(aws route53 list-hosted-zones-by-name --dns-name "$zone" --output text \
  --query "HostedZones[?Name=='$zone.' && Config.PrivateZone==\` + "`false\\`" + `].Id")
id=${id#/hostedzone/}
case $id in ''|*[^A-Z0-9]*) stop "this account has no public zone $zone, or more than one." ;; esac
`
	route53New = `user=USER
aws iam get-user --user-name "$user" >/dev/null 2>&1 ||
  aws iam create-user --user-name "$user" >/dev/null
`
	route53Old = `user=$(aws iam get-access-key-last-used --access-key-id ACCESS --query UserName --output text)
`
	// What the user may write already stays: the policy is written anew as a whole. Amazon
	// gives one user's own policies 2,048 characters together, blanks not counted.
	route53Policy = `old=$(aws iam get-user-policy --user-name "$user" --policy-name rootwell --output text \
  --query 'PolicyDocument.Statement[1].Condition."ForAllValues:StringEquals"."route53:ChangeResourceRecordSetsNormalizedRecordNames"' 2>/dev/null) || old=
list=$(printf '%s\n' $names $old | grep 'PROOFS' | sort -u | sed 's/.*/"&"/' | paste -sd, -)
zone_arn=arn:aws:route53:::hostedzone/$id
policy='{"Version":"2012-10-17","Statement":[
{"Effect":"Allow","Action":["route53:GetHostedZone","route53:ListResourceRecordSets"],"Resource":"'"$zone_arn"'"},
{"Effect":"Allow","Action":"route53:ChangeResourceRecordSets","Resource":"'"$zone_arn"'","Condition":{"ForAllValues:StringEquals":{
"route53:ChangeResourceRecordSetsNormalizedRecordNames":['"$list"'],
"route53:ChangeResourceRecordSetsRecordTypes":["TXT"]}}}]}'
[ "$(printf %s "$policy" | tr -d ' \n' | wc -c)" -le 2048 ] ||
  stop "Amazon gives one user no room for so many names. In Rootwell press “It is somewhere else”, and choose “Anywhere else”."
aws iam put-user-policy --user-name "$user" --policy-name rootwell --policy-document "$policy"
`
	route53Key = `key=$(aws iam create-access-key --user-name "$user" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text) ||
  stop "the user $user has two access keys already. Delete one at IAM, and run this again."
echo; echo "Paste this line into Rootwell:"; echo
echo route53 "$id" $key
)
`
	widened = `echo; echo "Done. Go back to Rootwell, and press Look again."
)
`
)

// Azure are the lines for Azure Cloud Shell, with Bash. They end with the one line to
// paste into Rootwell. With the ID of an application that is there already they let it
// write records as well, and give it no other secret.
func Azure(zone string, records []string, app string) (string, error) {
	if check(zone, records) != nil || strings.ContainsFunc(app, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
	}) {
		return "", ErrInput
	}
	who, end := azureNew, azureKey
	if app != "" {
		who, end = azureOld, widened
	}
	return fill(azureHead+who+azureRoles+end, "ZONE", zone, "RECORDS", strings.Join(records, " "), "APPNAME", name(zone), "APPID", app), nil
}

const (
	azureHead = `(
set -efu
zone=ZONE
names='RECORDS'
stop() { echo "Nothing more was done: $1" >&2; exit 1; }
id=$(az network dns zone list --query "[?name=='$zone'].id" --output tsv)
[ "$(printf '%s\n' "$id" | grep -c '^/subscriptions/')" = 1 ] ||
  stop "this subscription has no public zone $zone, or more than one."
group=$(printf %s "$id" | cut -d/ -f5)
`
	azureNew = `set -- $(az ad sp create-for-rbac --display-name APPNAME --query '[tenant,appId,password]' --output tsv)
[ $# = 3 ] || stop "Azure made no application."
app=$2
`
	azureOld = `app=APPID
`
	// The role is given for each record by itself, and Azure gives it only for one that
	// is there. An empty one is not seen in the DNS.
	azureRoles = `who=$(az ad sp show --id "$app" --query id --output tsv)
for name in $names; do
  record=${name%".$zone"}
  if [ "$name" = "$zone" ]; then record=@; fi
  az network dns record-set txt show -g "$group" -z "$zone" -n "$record" --output none 2>/dev/null ||
    az network dns record-set txt create -g "$group" -z "$zone" -n "$record" --ttl 60 --output none
  az role assignment create --assignee-object-id "$who" --assignee-principal-type ServicePrincipal \
    --role 'DNS Zone Contributor' --scope "$id/TXT/$record" --output none
done
`
	azureKey = `echo; echo "Paste this line into Rootwell:"; echo
echo azure "$id" "$1" "$2" "$3"
)
`
)

// KeyName is what the key at a DNS server of one's own is called in the lines for it.
const KeyName = "rootwell"

// BIND are the settings that let the key write records, for the block of the zone. With
// more they are only the lines to add to those that are there: BIND takes one
// update-policy in a zone.
func BIND(zone string, records []string, more bool) (string, error) {
	if check(zone, records) != nil {
		return "", ErrInput
	}
	var b strings.Builder
	for _, r := range records {
		b.WriteString("    grant " + KeyName + " name " + r + ". TXT;\n")
	}
	if more {
		return b.String(), nil
	}
	return "update-policy {\n" + b.String() + "};\n", nil
}

// Knot are the settings that let the key write records at Knot DNS. With more they are
// only the names to add to the list that is there.
func Knot(zone string, records []string, more bool) (string, error) {
	if check(zone, records) != nil {
		return "", ErrInput
	}
	if more {
		return strings.Join(records, "., ") + ".\n", nil
	}
	return "acl:\n  - id: " + KeyName + "\n    key: " + KeyName + "\n    action: update\n    update-type: TXT\n" +
		"    update-owner: name\n    update-owner-match: equal\n    update-owner-name: [" + strings.Join(records, "., ") + ".]\n" +
		"zone:\n  - domain: " + zone + "\n    acl: " + KeyName + "\n", nil
}
