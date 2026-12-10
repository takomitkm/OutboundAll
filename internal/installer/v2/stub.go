package installer

import "errors"

var (
	ErrNotImplemented = errors.New("installer: not implemented")
	ErrBadBootstrap   = errors.New("installer: bootstrap hash mismatch")
)

type Bootstrap struct {
	URL    string
	SHA256 string
}

type Plan struct {
	DataDir    string
	Port       int
	NodeName   string
	TokenHash  string
	Command    string
	Autostart  bool
	ReuseState bool
	Exe        string
}

type Result struct {
	Ready      bool
	RolledBack bool
}

type Installer struct{}
