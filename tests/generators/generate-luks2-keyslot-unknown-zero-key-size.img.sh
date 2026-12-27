#!/bin/bash

. lib.sh

#
# *** Description ***
#
# generate header with well-formed json format
# where keyslot of unknown type with zero (volume) key size
# is the first keyslot assigned to the volume key digest
#

# $1 full target dir
# $2 full source luks2 image

generate()
{
	# add the new keyslot area after the last existing area
	json_str=$(_jq '
		([.keyslots[].area | (.offset | tonumber) + (.size | tonumber)] | max) as $off |
		.keyslots."9" = {type: "unknown", key_size: 0,
				 area: {type: "raw", offset: ($off | tostring), size: "4096"}} |
		.digests."0".keyslots |= ["9"] + .' $TMPDIR/json0)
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
	_jq 'if (.keyslots."9".key_size != 0) or (.digests."0".keyslots[0] != "9")
	       then error("Unexpected value in result json") else empty end' $TMPDIR/json_res0 || exit 5
}

lib_prepare $@
generate
check
lib_cleanup
