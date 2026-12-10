package v2

import (
	"strings"
	"testing"
)

func TestKEXList(t *testing.T) {
	got := KEXList()
	if !strings.Contains(got, "mlkem768x25519-sha256") || !strings.Contains(got, "sntrup761x25519-sha512") {
		t.Fatalf("bad KEX list: %q", got)
	}
	if strings.Contains(strings.ToLower(got), "curve25519") {
		t.Fatal("classical KEX present")
	}
}

func TestCheckServerKEX(t *testing.T) {
	if err := CheckServerKEX("kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512"); err != nil {
		t.Fatalf("valid PQ line rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"kexalgorithms curve25519-sha256",
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256",
		"nonsense mlkem768x25519-sha256",
	} {
		if err := CheckServerKEX(bad); err == nil {
			t.Errorf("accepted bad line %q", bad)
		}
	}
}

func TestCheckClientKEX(t *testing.T) {
	if err := CheckClientKEX([]string{"diffie-hellman-group14-sha256"}); err == nil {
		t.Fatal("classical-only client accepted")
	}
	if err := CheckClientKEX([]string{"sntrup761x25519-sha512@openssh.com"}); err != nil {
		t.Fatalf("sntrup client rejected: %v", err)
	}
}

func TestGenerateSSHDConfig(t *testing.T) {
	cfg := GenerateSSHDConfig(SSHDConfigParams{
		Port: "19022", HostKey: "keys/host_ed25519", AuthorizedKeys: "keys/authorized_keys",
		PidFile: "state/sshd.pid", AllowUsers: "outboundall",
	})
	for _, want := range []string{
		"ListenAddress 127.0.0.1", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no", "AllowTcpForwarding no",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"ListenAddress 0.0.0.0", "PasswordAuthentication yes", "KexAlgorithms curve25519"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
}

func TestGenerateSSHDConfigWithCAKeepsPQOnly(t *testing.T) {
	cfg := GenerateSSHDConfig(SSHDConfigParams{
		Port: "19443", HostKey: "host", AuthorizedKeys: "ak", PidFile: "pid",
		TrustedUserCAKeys: "ca.pub", AuthorizedPrincipalsFile: "principals",
	})
	for _, want := range []string{
		"TrustedUserCAKeys ca.pub",
		"AuthorizedPrincipalsFile principals",
		"KexAlgorithms " + KEXList(),
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %q in config:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "curve25519") {
		t.Fatalf("classical KEX leaked into CA config:\n%s", cfg)
	}
}
