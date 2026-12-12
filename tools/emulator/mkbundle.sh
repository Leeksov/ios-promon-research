#!/bin/sh
# mkbundle.sh <sample> : build the app bundle for <sample> inside the overlay rootfs (symlinks only)
S=$1; R=${PROMON_RESEARCH:-research}
UUID=$(python3 -c "import uuid,sys;print(str(uuid.uuid5(uuid.NAMESPACE_DNS,'promon-rt-'+sys.argv[1])).upper())" $S)
[ "$S" = laserx ] && UUID=2305AA14-F491-40E0-BF02-88BDBABF51AE
EXE=$(/usr/bin/plutil -extract CFBundleExecutable raw $R/crypto/bundles/$S/Info.plist)
APP=$R/runtime3/rootfs/private/var/containers/Bundle/Application/$UUID/$EXE.app
rm -rf "$R/runtime3/rootfs/private/var/containers/Bundle/Application/$UUID"; mkdir -p "$APP/Frameworks/$S.framework"
for f in $R/crypto/bundles/$S/*; do [ -f "$f" ] && ln -f "$f" "$APP/$(basename "$f")"; done
ln -f "$R/rasp-integrity/ipa/$S/$(ls $R/rasp-integrity/ipa/$S | grep -v -e '\.txt$' -e plist -e xcent -e CodeResources | head -1)" "$APP/$EXE"
ln -f ${PROMON_SAMPLES:-samples}/$S.framework/$S "$APP/Frameworks/$S.framework/$S"
ln -f ${PROMON_SAMPLES:-samples}/$S.framework/Info.plist "$APP/Frameworks/$S.framework/Info.plist"
mkdir -p "$APP/_CodeSignature"; ln -f $R/rasp-integrity/ipa/$S/CodeResources "$APP/_CodeSignature/CodeResources"
echo "$APP"
