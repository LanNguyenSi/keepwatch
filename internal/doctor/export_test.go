package doctor

// SetDaemonResolver replaces the resolver of the watch daemon's allowlist for
// a test and returns the function that puts the real one back.
func SetDaemonResolver(r Resolver) (restore func()) {
	old := daemonResolver
	daemonResolver = func() Resolver { return r }
	return func() { daemonResolver = old }
}
