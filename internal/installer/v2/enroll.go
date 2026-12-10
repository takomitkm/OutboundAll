package installer

const TailnetAuthKeyEnv = "OUTBOUNDALL_TAILNET_AUTHKEY"

// PrepareEnrollment builds an install plan after the Control API has issued a
// short-lived PreAuthKey. The key stays in memory in the caller; the plan
// records only the NAME of the environment variable used to hand it to tsnet.
// The preAuthKey parameter is intentionally unused: accepting it keeps the
// call site explicit that a key was obtained, while making it structurally
// impossible to persist it in the plan.
func PrepareEnrollment(dataDir string, _ string, port int) (Plan, error) {
	if dataDir == "" || port < PortStart || port > PortEnd {
		return Plan{}, ErrBadBootstrap
	}
	return Plan{
		DataDir: dataDir, Port: port,
		NodeName: "A-" + baseName(dataDir), TokenHash: "",
		Command: "OutboundAll.exe v2 node run", Autostart: true,
		Exe: "OutboundAll.exe", AuthKeyEnv: TailnetAuthKeyEnv,
	}, nil
}

func baseName(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == 92 || p[i] == 47 { // Windows and POSIX path separators
			return p[i+1:]
		}
	}
	return p
}
