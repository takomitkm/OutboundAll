package cli

// launchDetachedNode is the seam used by tests to observe how the enrollment
// key reaches the Node process. The key travels only as an environment
// variable; argv never contains it.
func launchDetachedNode(start func(cfgPath, registryPath, authKeyEnv, preAuthKey string) (*nodeHandle, error), cfgPath, registryPath, authKeyEnv, preAuthKey string) error {
	_, err := start(cfgPath, registryPath, authKeyEnv, preAuthKey)
	return err
}
