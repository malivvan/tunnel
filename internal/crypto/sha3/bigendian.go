package sha3

import "runtime"

// isBigEndianArch reports whether the target architecture is big-endian.
const isBigEndianArch = runtime.GOARCH == "s390x" || runtime.GOARCH == "ppc64" || runtime.GOARCH == "mips" || runtime.GOARCH == "mips64"
