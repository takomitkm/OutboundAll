//go:build !linux && !windows

package v2

// platformUDPPortBound is not implemented on platforms without a supported
// socket-verification path. The live test uses socketCheckSupported() to skip
// the socket assertion there, and socketCheckDescription() documents why.
func platformUDPPortBound(port int) bool { return false }
