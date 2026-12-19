#!/bin/bash

. lib.sh

#
# *** Description ***
#
# generate primary header with linear segment containing
# integrity field (allowed in crypt segment only)
#
# secondary header is corrupted on purpose as well
#

# $1 full target dir
# $2 full source luks2 image

generate()
{
	# append linear segment, valid except for the integrity field
	json_str=$(_jq '.segments."0".size = "512" |
			.segments."1" = {type:"linear", offset: (.segments."0".offset | tonumber + 512 | tostring), size: "dynamic",
					 integrity: { type: "hmac(sha256)", journal_encryption: "none", journal_integrity: "none" }}' $TMPDIR/json0)
	test ${#json_str} -lt $((LUKS2_JSON_SIZE*512)) || exit 2

	write_luks2_json "$json_str" $TMPDIR/json0

	lib_mangle_json_hdr0_kill_hdr1
}

check()
{
	lib_hdr1_killed || exit 2

	read_luks2_json0 $TGT_IMG $TMPDIR/json_res0
	_jq 'if (.segments."1".type != "linear") or
		(.segments."1".integrity.type != "hmac(sha256)")
	       then error("Unexpected value in result json") else empty end' $TMPDIR/json_res0 || exit 5
}

lib_prepare $@
generate
check
lib_cleanup
