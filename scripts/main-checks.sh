#!/bin/sh
# Says how the checks that run on main by themselves stand: CI and CodeQL after
# the last merge, and every workflow with a schedule (ADR 0123, ADR 0133; most
# of the code is Porch's). Nobody waits for any of them. Fuzzing was red here
# on 18 nights from September to December 2026, and nobody was told.
#
#   sh scripts/main-checks.sh            how main stands now
#   sh scripts/main-checks.sh <commit>   on that commit alone, before a release
#
# It prints "green" and nothing else, or a line for each check that is not:
# its name, how it ended and where to read it, with tabs between them. The same
# goes to the error output for a person. A check it could not ask about is an
# error, and never green.
#
# What counts is the newest answer of each job, not of each run: a workflow
# with two schedules skips a job on one of them, and a skipped job has said
# nothing. A job that said nothing in nine days, which is a week and a late
# start, has stopped running, and that is not green either. A job that was red
# when it was renamed or taken away is told for as long.
#
# Neither is a workflow none of whose jobs said anything: a run cancelled before
# any job began has none to be red, and passed for green until 29 December 2026
# where no older run could answer for it. Of CI and CodeQL only the newest is
# read, and a commit to release may have only one.
#
# CodeQL is switched on in the repository's settings and has no file here, so it
# is asked for by name. Switched off, it is not green either. It says that the
# look was taken, not that nothing was found: what it found stands on the
# Security page.
#
# Runs still going are waited for, up to forty minutes. For a release, so is a
# workflow that has not run on that commit in the last day: it has to be
# started. CI and CodeQL run once a commit, so their answer keeps. The first look for a
# release comes after a pause, because GitHub can take a moment to list a run
# that was just started, and the one before it would answer in its place.
set -eu
cd "$(dirname "$0")/.."
repo=${GITHUB_REPOSITORY:-denyfirst/rootwell}
pause=${MAIN_CHECKS_PAUSE:-30} tries=${MAIN_CHECKS_TRIES:-80}

# What a new release answers, so it does not hold one up: a job, by its
# workflow's name and its own, and workflows, by their files. When the newest
# release has a known vulnerability, the next one is the cure. A tool that is
# behind is no fault of the release either.
cured='Security watch: Known vulnerabilities in the latest release'
outside='versions.yml'

commit=
if [ $# -gt 0 ]; then commit=$(git rev-parse --verify --quiet "$1^{commit}"); fi
if [ -n "${commit}" ]; then since=$(date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%SZ); else since=$(date -u -d '9 days ago' +%Y-%m-%d); fi
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

# Asked again when no answer comes, and only then.
ask() {
	n=1
	until gh api "$@" >"${tmp}/answer"; do
		if [ "${n}" -ge 3 ]; then
			echo 'GitHub gave no answer, so nothing is known.' >&2
			return 1
		fi
		n=$((n + 1))
		sleep "${pause}"
	done
	cat "${tmp}/answer"
}

codeql=dynamic/github-code-scanning/codeql
codeql_id=$(ask "repos/${repo}/actions/workflows?per_page=100" \
	--jq ".workflows[] | select(.path == \"${codeql}\" and .state == \"active\") | .id")

files=
if [ -n "${codeql_id}" ]; then files=codeql; fi
for path in .github/workflows/*.yml; do
	file=${path##*/}
	case " ${outside} " in *" ${file} "*) if [ -n "${commit}" ]; then continue; fi ;; esac
	if [ "${file}" = ci.yml ] || grep -q '^  schedule:' "${path}"; then files="${files} ${file}"; fi
done
name_of() { if [ "$1" = codeql ]; then echo CodeQL; else sed -n 's/^name: //p' ".github/workflows/$1" | tr -d '\r'; fi; }
page_of() {
	if [ "$1" = codeql ]; then set -- "${codeql#dynamic/}"; fi
	echo "https://github.com/${repo}/actions/workflows/$1"
}
# These two start by themselves after a merge, and ask everything every time.
by_itself() { [ "$1" = ci.yml ] || [ "$1" = codeql ]; }

# The runs of each workflow, newest first, and what is still to come.
read_runs() {
	: >"${tmp}/wait"
	for file in ${files}; do
		asked=${file} keeps=no
		case "${file}" in
		ci.yml) events='.event == "push"' keeps=yes ;;
		# GitHub starts it once a week as well, so it can stop running too.
		codeql) events='.event == "dynamic"' asked=${codeql_id} keeps=${commit:+yes} ;;
		*) events='(.event == "schedule" or .event == "workflow_dispatch")' ;;
		esac
		query="per_page=100&branch=main"
		if [ -n "${commit}" ]; then query="${query}&head_sha=${commit}"; fi
		if [ "${keeps}" != yes ]; then query="${query}&created=%3E%3D${since}"; fi
		ask "repos/${repo}/actions/workflows/${asked}/runs?${query}" \
			--jq ".workflow_runs[] | select(${events}) | [.id, .status, (.conclusion // \"none\"), .html_url] | @tsv" >"${tmp}/runs-${file}"
		if grep -qv "^[0-9]*	completed	" "${tmp}/runs-${file}"; then
			printf '%s\tstill running\t%s\n' "$(name_of "${file}")" "$(page_of "${file}")" >>"${tmp}/wait"
		elif [ -n "${commit}" ] && [ ! -s "${tmp}/runs-${file}" ]; then
			start=
			if ! by_itself "${file}"; then start=" in the last day, so start it: gh workflow run ${file}"; fi
			printf '%s\thas not run on this commit%s\t%s\n' "$(name_of "${file}")" "${start}" "$(page_of "${file}")" >>"${tmp}/wait"
		fi
	done
}

: >"${tmp}/said"
i=1
if [ -n "${commit}" ]; then sleep "${pause}"; fi
read_runs
while [ -s "${tmp}/wait" ] && [ "${i}" -lt "${tries}" ]; do
	if ! cmp -s "${tmp}/wait" "${tmp}/said"; then
		cp "${tmp}/wait" "${tmp}/said"
		cut -f1,2 <"${tmp}/wait" | sed 's/	/: /; s/^/waiting for /' >&2
	fi
	i=$((i + 1))
	sleep "${pause}"
	read_runs
done

cp "${tmp}/wait" "${tmp}/red"
if [ -z "${codeql_id}" ]; then
	printf 'CodeQL\tis switched off\thttps://github.com/%s/settings/security_analysis\n' "${repo}" >>"${tmp}/red"
fi
for file in ${files}; do
	name=$(name_of "${file}")
	page=$(page_of "${file}")
	grep '	completed	' "${tmp}/runs-${file}" >"${tmp}/done" || true
	# So the newest run of these two is their answer.
	if by_itself "${file}"; then sed -n 1p "${tmp}/done" >"${tmp}/one" && mv "${tmp}/one" "${tmp}/done"; fi
	if [ ! -s "${tmp}/done" ]; then
		if ! grep -q "^${name}	" "${tmp}/wait"; then printf '%s\thas not run\t%s\n' "${name}" "${page}" >>"${tmp}/red"; fi
		continue
	fi
	: >"${tmp}/jobs"
	while IFS='	' read -r id _ conclusion url; do
		ask --paginate "repos/${repo}/actions/runs/${id}/jobs?per_page=100" \
			--jq '.jobs[] | [.name, (.conclusion // "none"), .html_url] | @tsv' </dev/null >"${tmp}/of-run"
		cat "${tmp}/of-run" >>"${tmp}/jobs"
		# How a run ended counts where no job of it says so: one whose file GitHub
		# could not read has no jobs to be red.
		if cut -f2 "${tmp}/of-run" | grep -qvx 'success\|skipped'; then
			conclusion=success
		elif [ ! -s "${tmp}/of-run" ] && [ "${conclusion}" = cancelled ]; then
			conclusion=skipped
		fi
		printf 'the run itself\t%s\t%s\n' "${conclusion}" "${url}" >>"${tmp}/jobs"
	done <"${tmp}/done"
	each=yes
	if by_itself "${file}"; then each=no; fi
	awk -F '\t' -v name="${name}" -v page="${page}" -v each="${each}" '
		$2 == "skipped" { if (!($1 in said)) idle[$1] = 1; next }
		!($1 in said) {
			said[$1] = 1
			delete idle[$1]
			if ($1 != "the run itself" || $2 != "success") answered = 1
			if ($2 != "success") print name ": " $1 "\t" $2 "\t" $3
		}
		END {
			if (each == "yes") for (job in idle) if (job != "the run itself") { answered = 1; print name ": " job "\thas not run\t" page }
			if (!answered) print name "\thas not run\t" page
		}
	' "${tmp}/jobs" >>"${tmp}/red"
done

if [ -n "${commit}" ]; then
	awk -F '\t' -v cured="${cured}" '$1 == cured' "${tmp}/red" >"${tmp}/cured"
	awk -F '\t' -v cured="${cured}" '$1 != cured' "${tmp}/red" >"${tmp}/left"
	mv "${tmp}/left" "${tmp}/red"
	awk -F '\t' '{ print $1 ": " $2 ". A new release is the cure, so it does not stop one.\n  " $3 }' "${tmp}/cured" >&2
fi
if [ -s "${tmp}/red" ]; then
	sort "${tmp}/red"
	sort "${tmp}/red" | awk -F '\t' '{ print "NOT GREEN: " $1 ": " $2 "\n  " $3 }' >&2
else
	echo green
fi
