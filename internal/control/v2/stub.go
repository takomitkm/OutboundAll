package control

import "time"

type Invite struct {
	ID         string
	Token      string
	TokenHash  string
	UserID     string
	NodeName   string
	Tags       []string
	ExpiresAt  time.Time
	Revoked    bool
	UsedAt     *time.Time
	InstallCmd string
}

type NodeCatalogEntry struct {
	NodeID             string
	StableID           string
	NodeKey            string
	UserID             string
	WindowsUser        string
	Hostname           string
	TailscaleVersion   string
	SSHDVersion        string
	TailnetIPs         []string
	TailnetPort        int
	SSHHostKey         string
	SSHHostFingerprint string
	PQCapable          bool
	Status             string
	Seq                uint64
	ExpiresAt          time.Time
}
