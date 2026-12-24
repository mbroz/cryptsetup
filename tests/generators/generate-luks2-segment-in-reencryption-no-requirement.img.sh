#!/bin/bash

. lib.sh

#
# *** Description ***
#
# generate header with well-formed json format
# where segment with in-reencryption flag is assigned to two digests
# with keyslots of different key sizes, but the reencryption
# requirement flag is missing
#

# $1 full target dir
# $2 full source luks2 image

generate()
{
	# add the new keyslot area after the last existing area
	json_str=$(_jq '
		([.keyslots[].area | (.offset | tonumber) + (.size | tonumber)] | max) as $off |
		.keyslots."9" = {type: "unknown", key_size: (.keyslots."0".key_size / 2),
				 area: {type: "raw", offset: ($off | tostring), size: "4096"}} |
		.segments."0".flags = ["in-reencryption"] |
		.digests."1" = (.digests."0" | .keyslots = ["9"] | .segments = ["0"])' $TMPDIR/json0)
	test ${#json_str} -lt $((LUKS2_JSON_SIZE*512)) || exit 2

	write_luks2_json "$json_str" $TMPDIR/json0
	write_luks2_json "$json_str" $TMPDIR/json1

	lib_mangle_json_hdr0
	lib_mangle_json_hdr1
}

check()
{
	lib_hdr0_checksum || exit 2
	lib_hdr1_checksum || exit 2

	read_luks2_json0 $TGT_IMG $TMPDIR/json_res0
	_jq 'if (.keyslots."9".key_size == .keyslots."0".key_size) or
		(.digests."0".segments != ["0"]) or (.digests."1".segments != ["0"]) or
		(.digests."1".keyslots != ["9"]) or
		(.segments."0".flags != ["in-reencryption"]) or (.config.requirements != null)
	       then error("Unexpected value in result json") else empty end' $TMPDIR/json_res0 || exit 5
}

lib_prepare $@
generate
check
lib_cleanup
