#!/bin/sh
IDADIR="/Applications/IDA Professional 9.5.app/Contents/MacOS" python3 -E ${PROMON_RESEARCH:-research}/runtime3/scripts/dec.py "$@"
