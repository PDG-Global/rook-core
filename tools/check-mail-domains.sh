#!/bin/sh
# Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of Rook.
#
# Rook is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Rook is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with Rook.  If not, see <https://www.gnu.org/licenses/>.

# check-mail-domains.sh — re-verify the DNS posture recorded in tools/mail-domains.tsv.
#
# This is the OTHER half of tools/check-contact-addresses.sh.
#   That check is static: it fails a build when an address is published on a domain not in the table.
#   This check is live: it fails when the world has changed under the table.
#
# Why both: a dated allowlist entry is a promise that expires, and nothing in a static check notices.
# If rcommerce.app loses its MX, the static check keeps green-lighting addresses on a dead domain —
# the exact failure the allowlist exists to prevent, reintroduced by its own configuration.
#
# Deliberately NOT wired into preflight or CI: a check that needs the network fails for unrelated
# reasons, and checks that fail for unrelated reasons get disabled. Run it on a schedule instead
# (weekly, alongside the docs audit) and treat drift as a finding to report, never as a deploy gate.
#
# Usage: check-mail-domains.sh [tsv]
# Exit:  0 all rows match · 1 drift found · 2 usage/setup error
#
# Queries used to populate a row:
#   dig +short MX <domain>
#   dig +short TXT <domain> | grep -i 'v=spf1'
#   dig +short TXT _dmarc.<domain> | grep -i 'v=DMARC1'

set -u

tsv=${1:-$(dirname "$0")/mail-domains.tsv}
[ -r "$tsv" ] || { echo "ERROR: cannot read $tsv" >&2; exit 2; }
command -v dig >/dev/null 2>&1 || { echo "ERROR: dig not found" >&2; exit 2; }

drift=0
checked=0

# header: domain mx_host spf dmarc_policy verified
while IFS="$(printf '\t')" read -r domain want_mx want_spf want_dmarc verified; do
  case "$domain" in ''|'#'*|domain) continue ;; esac
  checked=$((checked + 1))

  got_mx=$(dig +short MX "$domain" 2>/dev/null | awk '{print $2}' | head -1 | sed 's/\.$//')
  [ -n "$got_mx" ] || got_mx=NONE

  got_spf=$(dig +short TXT "$domain" 2>/dev/null | tr -d '"' | grep -i '^v=spf1' | head -1)
  [ -n "$got_spf" ] || got_spf=NONE

  got_dmarc=$(dig +short TXT "_dmarc.$domain" 2>/dev/null | tr -d '"' | grep -i '^v=DMARC1' | head -1)
  if [ -n "$got_dmarc" ]; then
    got_policy=$(printf '%s' "$got_dmarc" | tr ';' '\n' | sed -n 's/.*p=\([a-z]*\).*/\1/p' | head -1)
    [ -n "$got_policy" ] || got_policy=NONE
  else
    got_policy=NONE
  fi

  row_drift=0
  [ "$got_mx" = "$want_mx" ]     || { printf '  DRIFT  %s: MX is "%s", table says "%s"\n' "$domain" "$got_mx" "$want_mx"; row_drift=1; }
  [ "$got_spf" = "$want_spf" ]   || { printf '  DRIFT  %s: SPF is "%s", table says "%s"\n' "$domain" "$got_spf" "$want_spf"; row_drift=1; }
  [ "$got_policy" = "$want_dmarc" ] || { printf '  DRIFT  %s: DMARC p= is "%s", table says "%s"\n' "$domain" "$got_policy" "$want_dmarc"; row_drift=1; }

  if [ "$row_drift" -eq 0 ]; then
    printf '  ok     %-16s %s  (table verified %s)\n' "$domain" "$want_mx / $want_dmarc" "$verified"
  else
    drift=$((drift + 1))
    if [ "$want_mx" != NONE ]; then
      printf '  hint   %s: table says this domain accepts mail — published addresses on it may be broken; fix the domain, or update the row if the change is intended\n' "$domain"
    elif [ "$got_mx" = NONE ]; then
      printf '  hint   %s: still accepts no mail — it gained explicit anti-spoofing records (v=spf1 -all / DMARC reject), the no-mail posture; update the row, nothing else changes\n' "$domain"
    else
      printf '  hint   %s: a no-mail domain gained MX — it may now accept mail, so "never publish an address there" is out of date; re-verify, then update the table and the checker together\n' "$domain"
    fi
  fi
done < "$tsv"

if [ "$checked" -eq 0 ]; then
  echo "ERROR: no rows read from $tsv" >&2
  exit 2
fi

if [ "$drift" -gt 0 ]; then
  cat >&2 <<'EOF'

  The world disagrees with tools/mail-domains.tsv. Two directions, both matter:
    - a MAIL domain lost MX/SPF/DMARC  -> published addresses on it are now broken; fix the domain.
    - a NO-MAIL domain gained MX       -> it may now accept mail, so "never publish an address
                                          there" is out of date; update table and checker together.
    - a NO-MAIL domain gained only SPF -all / DMARC reject
                                       -> that IS the no-mail posture made explicit; just update
                                          the row (see the per-row hints above).
  Re-run the three queries, then update the row and its verified date.
EOF
  echo "MAIL DOMAINS: $drift of $checked row(s) drifted." >&2
  exit 1
fi

echo "  PASS  $checked domain(s) match the recorded posture"
exit 0
