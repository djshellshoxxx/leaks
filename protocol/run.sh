#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# ST-030 / SECT-008 formal-model regression runner (specs/29, ADR-006, REQ-H-63).
#
# Runs every ProVerif model in protocol/models/ and every seeded variant of it, with a timeout,
# and compares the result of every query with protocol/expected/results.txt. Exit status:
#   0  every result equals the expected list and the structural checks pass
#   1  a result changed, a query was added/removed without updating the list, or a check failed
#   2  could not run (prover missing, wrong version, bad arguments)
#
# Query tags. Each query in a model is preceded by exactly one tag comment:
#   (*@lemma NAME [V-a,V-b]: text *)  property of the design; must be true in the base model;
#                                     [..] names its sanity (reachability) queries
#   (*@reach NAME *)                  reachability sanity query; must be reachable in the base
#                                     model (ProVerif prints "not ... is false")
#   (*@limit NAME: text *)            documented limit of the design; false by design
#   (*@finding NAME: text *)          false for the design as specified; reported, not weakened
# Variants. (*@variant broken NAME: text *) or (*@variant fix NAME: text *). In the source:
#   a line ending in (*-NAME*) is dropped, and (*+NAME text +*) becomes text.
#   A broken variant must make at least one lemma false (the runner must see it FAIL).
#   A fix variant must make at least one finding true.
#
# Usage: protocol/run.sh [--update] [--model NAME] [--self-test]
#   --update     rewrite expected/results.txt from this run (review the diff before committing)
#   --model N    run only models/N.pv (no comparison of the other models)
#   --self-test  check the parser and the argument handling on protocol/tests/ fixtures
# Environment: PROVERIF (default: proverif in PATH), PV_TIMEOUT seconds per run (default 1800).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
MODELS="$HERE/models"
LIB="$MODELS/candor.pvl"
EXPECTED="$HERE/expected/results.txt"
PROVERIF=${PROVERIF:-proverif}
PV_TIMEOUT=${PV_TIMEOUT:-1800}
WANT_VERSION="2.05"

die() { echo "run.sh: $*" >&2; exit 2; }

update=0; only=""; selftest=0
while [ $# -gt 0 ]; do
  case "$1" in
    --update) update=1 ;;
    --model) [ $# -ge 2 ] || die "--model needs a name"; only=$2; shift
      case "$only" in ""|*[!A-Za-z0-9-]*) die "no model named '$only'" ;; esac ;;
    --self-test) selftest=1 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
[ "$update" -eq 0 ] || [ -z "$only" ] || die "--update needs a full run"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/candor-formal.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Tags of a model, in query order: "kind name sanity-list" (sanity "-" when absent).
tags() {
  grep -o '(\*@\(lemma\|reach\|limit\|finding\) [A-Za-z0-9-]*\( \[[A-Za-z0-9,-]*\]\)\?' "$1" |
    sed -e 's/^(\*@//' -e 's/ \[\(.*\)\]$/ \1/' | awk '{ print $1, $2, (NF > 2 ? $3 : "-") }'
}

# Variants of a model: "kind name".
variants() {
  grep -o '(\*@variant \(broken\|fix\) [A-Za-z0-9-]*' "$1" | sed 's/^(\*@variant //'
}

# Apply a variant to a model (stdout).
apply_variant() {
  sed -e "/(\*-$2\*)/d" -e "s/(\*+$2 \(.*\) +\*)/\1/" "$1"
}

# Results of a ProVerif log, one per line: true | false | unproved.
results() {
  sed -n '/^Verification summary:/,$p' "$1" |
    grep -E '^( - )?Query ' |
    awk '/ is true\.$/ { print "true"; next }
         / is false\.$/ { print "false"; next }
         / cannot be proved\.$/ { print "unproved"; next }
         { print "unparsed" }'
}

# Run one model/variant; prints "model variant kind name result" lines.
run_one() {
  local model=$1 variant=$2 src=$3 log="$WORK/$1.$2.log" status=0
  timeout "$PV_TIMEOUT" "$PROVERIF" -lib "$LIB" "$src" > "$log" 2>&1 || status=$?
  local tagf="$WORK/$1.$2.tags" resf="$WORK/$1.$2.res"
  tags "$src" > "$tagf"
  if [ "$status" -eq 124 ]; then
    awk -v m="$model" -v v="$variant" '{ print m, v, $1, $2, "timeout" }' "$tagf"; return
  fi
  if [ "$status" -ne 0 ] || grep -q '^Error' "$log"; then
    awk -v m="$model" -v v="$variant" '{ print m, v, $1, $2, "error" }' "$tagf"
    grep -m3 -B2 '^Error' "$log" >&2 || true; return
  fi
  results "$log" > "$resf"
  if [ "$(wc -l < "$tagf")" -ne "$(wc -l < "$resf")" ]; then
    echo "run.sh: $model/$variant: $(wc -l < "$tagf") tags but $(wc -l < "$resf") query results" >&2
    awk -v m="$model" -v v="$variant" '{ print m, v, $1, $2, "untagged" }' "$tagf"; return
  fi
  paste -d' ' "$tagf" "$resf" | awk -v m="$model" -v v="$variant" '{ print m, v, $1, $2, $4 }'
}

# Structural checks on the results of one model (file of "model variant kind name result").
check_model() {
  local model=$1 res=$2 src=$3 bad=0
  # base: lemmas true, reach reachable (false), limits and findings false
  while read -r m v kind name r; do
    [ "$v" = base ] || continue
    case "$kind:$r" in
      lemma:true|reach:false|limit:false|finding:false) ;;
      *) echo "CHECK $model: base $kind $name is $r" >&2; bad=1 ;;
    esac
  done < "$res"
  # every lemma names at least one sanity query of the same model
  while read -r kind name sanity; do
    [ "$kind" = lemma ] || continue
    if [ "$sanity" = "-" ]; then echo "CHECK $model: lemma $name names no sanity query" >&2; bad=1; continue; fi
    for s in ${sanity//,/ }; do
      grep -q "^$model base reach $s " "$res" || { echo "CHECK $model: lemma $name: no reach $s" >&2; bad=1; }
    done
  done < <(tags "$src")
  # variants: at least one broken; every broken variant fails a lemma; every fix variant fixes a finding
  local nbroken=0
  while read -r vkind vname; do
    if [ "$vkind" = broken ]; then
      nbroken=$((nbroken + 1))
      grep -Eq "^$model $vname lemma [^ ]+ (false|unproved)$" "$res" ||
        { echo "CHECK $model: broken variant $vname fails no lemma" >&2; bad=1; }
    else
      grep -Eq "^$model $vname finding [^ ]+ true$" "$res" ||
        { echo "CHECK $model: fix variant $vname fixes no finding" >&2; bad=1; }
    fi
  done < <(variants "$src")
  [ "$nbroken" -ge 1 ] || { echo "CHECK $model: no broken variant" >&2; bad=1; }
  # every marker in the source belongs to a declared variant
  local declared used
  declared=$(variants "$src" | awk '{ print $2 }' | sort -u)
  used=$(grep -o '(\*[-+][A-Za-z0-9-]*' "$src" | sed 's/^(\*[-+]//' | sort -u)
  for u in $used; do
    echo "$declared" | grep -qx "$u" || { echo "CHECK $model: marker $u has no @variant" >&2; bad=1; }
  done
  return $bad
}

if [ "$selftest" -eq 1 ]; then
  T="$HERE/tests"
  fail=0
  got=$(results "$T/summary-sample.log" | tr '\n' ' ')
  [ "$got" = "false true false unproved true false " ] || { echo "self-test: results(): got '$got'" >&2; fail=1; }
  got=$(tags "$T/tags-sample.pv" | tr '\n' ';')
  [ "$got" = "lemma L-one V-a,V-b;reach V-a -;reach V-b -;limit X-lim -;finding F-x -;" ] ||
    { echo "self-test: tags(): got '$got'" >&2; fail=1; }
  got=$(variants "$T/tags-sample.pv" | tr '\n' ';')
  [ "$got" = "broken drop-check;fix add-check;" ] || { echo "self-test: variants(): got '$got'" >&2; fail=1; }
  got=$(apply_variant "$T/tags-sample.pv" drop-check | grep -c 'CHECKED' || true)
  [ "$got" = "0" ] || { echo "self-test: apply_variant drop: got $got" >&2; fail=1; }
  got=$(apply_variant "$T/tags-sample.pv" add-check | grep -c '^  if added then$' || true)
  [ "$got" = "1" ] || { echo "self-test: apply_variant add: got $got" >&2; fail=1; }
  # regression: an unknown --model must be refused (it used to compare nothing with nothing and exit 0)
  for bad in m9-typo "" ../models/m2-reply; do
    st=0; PROVERIF=true "$HERE/run.sh" --model "$bad" >/dev/null 2>"$WORK/err" || st=$?
    { [ "$st" -eq 2 ] && grep -q 'no model named' "$WORK/err"; } ||
      { echo "self-test: --model '$bad' was not refused (exit $st)" >&2; fail=1; }
  done
  [ "$fail" -eq 0 ] && echo "self-test: ok"
  exit $fail
fi

# A name that matches no model must not end as "0 results as expected".
[ -z "$only" ] || [ -f "$MODELS/$only.pv" ] || die "no model named '$only' in $MODELS"

command -v "$PROVERIF" >/dev/null 2>&1 || die "ProVerif not found (set PROVERIF)"
ver=$("$PROVERIF" -help 2>&1 | sed -n 's/^Proverif \([0-9.]*\)\..*/\1/p' | head -1)
[ "$ver" = "$WANT_VERSION" ] || die "ProVerif $WANT_VERSION required, found '${ver:-unknown}'"

all="$WORK/all.txt"; : > "$all"
checks=0
for src in "$MODELS"/*.pv; do
  model=$(basename "$src" .pv)
  [ -z "$only" ] || [ "$only" = "$model" ] || continue
  [ -f "$src" ] || die "no models in $MODELS"
  res="$WORK/$model.txt"; : > "$res"
  start=$(date +%s)
  run_one "$model" base "$src" >> "$res"
  while read -r vkind vname; do
    apply_variant "$src" "$vname" > "$WORK/$model.$vname.pv"
    run_one "$model" "$vname" "$WORK/$model.$vname.pv" >> "$res"
  done < <(variants "$src")
  echo "ran $model in $(( $(date +%s) - start )) s" >&2
  check_model "$model" "$res" "$src" || checks=1
  cat "$res" >> "$all"
done

[ -s "$all" ] || die "no query results were produced"

if [ "$update" -eq 1 ]; then
  { echo "# SPDX-License-Identifier: AGPL-3.0-or-later"
    echo "# Expected ProVerif $WANT_VERSION results: model variant kind query result. Generated by run.sh --update."
    echo "# A reach query states that the situation cannot occur: false means reachable (the sanity check holds)."
    cat "$all"; } > "$EXPECTED"
  echo "wrote $EXPECTED" >&2
  exit $checks
fi

exp="$WORK/expected.txt"
grep -v '^#' "$EXPECTED" > "$exp" || true
if [ -n "$only" ]; then
  grep "^$only " "$exp" > "$exp.1" || true; mv "$exp.1" "$exp"
fi
[ -s "$exp" ] || { echo "run.sh: expected/results.txt has no results for this run" >&2; exit 1; }
if ! diff -u "$exp" "$all" > "$WORK/diff"; then
  echo "run.sh: results differ from expected/results.txt (- expected, + this run):" >&2
  cat "$WORK/diff" >&2
  exit 1
fi
[ "$checks" -eq 0 ] || { echo "run.sh: structural checks failed" >&2; exit 1; }
echo "formal models: $(grep -c . "$all") results as expected ($(grep -c ' base lemma ' "$all") lemmas proved)"
