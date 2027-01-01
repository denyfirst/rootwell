package onserver

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
)

const (
	// Program is where install.sh puts this program.
	Program = "/usr/local/sbin/rootwell-deliver"

	units       = "/etc/systemd/system"
	socketUnit  = "rootwell-deliver.socket"
	serviceUnit = "rootwell-deliver@.service"
	finishUnit  = "rootwell-deliver-finish.service"
	dropIn      = ".d/places.conf"
)

// confined is what both services may not do. They are root, for they change root's
// files, and keep of its powers only those over owners and rights of files.
const confined = `UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
`

// unitFiles are what systemd is told, by the names of the files. The folders and the
// addresses of the places stand apart, for they change.
func unitFiles(all []place) map[string]string {
	const made = "# Made by rootwell-deliver, and written anew when a place is added or removed.\n"
	files := map[string]string{
		socketUnit: made + `[Unit]
Description=Rootwell hands over certificates here

[Socket]
ListenStream=` + Folder + `/socket
SocketMode=0666
DirectoryMode=0700
Accept=yes
MaxConnections=4
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`,
		serviceUnit: made + `[Unit]
Description=Puts a certificate from Rootwell in its place
CollectMode=inactive-or-failed

[Service]
ExecStart=` + Program + ` serve
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=270
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
` + confined,
		finishUnit: made + `[Unit]
Description=Finishes what putting a certificate in its place had begun
DefaultDependencies=no
RequiresMountsFor=` + Places + `
After=local-fs.target
Before=basic.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=` + Program + ` finish
TimeoutStartSec=60
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
` + confined + `
[Install]
WantedBy=basic.target
`,
	}
	var folders, addresses []string
	for _, p := range all {
		for _, dir := range p.folders() {
			folders = append(folders, "-"+dir) // one that is gone must not stop the others
		}
		if at, err := netip.ParseAddrPort(p.Look); err == nil {
			addresses = append(append(addresses, at.Addr().String()), p.Networks...)
		}
	}
	slices.Sort(folders)
	slices.Sort(addresses)
	writable := made + "[Service]\nReadWritePaths=" + strings.Join(slices.Compact(folders), " ") + "\n"
	files[serviceUnit+dropIn] = writable + "IPAddressAllow=" + strings.Join(slices.Compact(addresses), " ") + "\n"
	if slices.ContainsFunc(all, func(p place) bool {
		return p.Container != "" || slices.ContainsFunc(p.others(), func(o place) bool { return o.Container != "" })
	}) {
		// The program in a container may run as another user, who gets a signal all the same.
		files[serviceUnit+dropIn] += "CapabilityBoundingSet=CAP_KILL\n"
	}
	files[finishUnit+dropIn] = writable
	return files
}

// arrange has systemd listen for Rootwell while there are places, and forget all of it
// when there are none.
func (s *Server) arrange(ctx context.Context, all []place) error {
	files := unitFiles(all)
	if len(all) == 0 {
		// What is not there any more has nothing to stop.
		_, _ = s.run(ctx, systemctl, "disable", "--now", "--", socketUnit, finishUnit)
		var failed []error
		for name := range files {
			if err := os.Remove(s.at(path.Join(units, name))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failed = append(failed, err)
			}
			if dir := path.Dir(name); dir != "." {
				_ = os.Remove(s.at(path.Join(units, dir))) // it stays when a person put something there
			}
		}
		_, err := s.run(ctx, systemctl, "daemon-reload")
		return errors.Join(append(failed, err)...)
	}
	for name, content := range files {
		at := s.at(path.Join(units, name))
		if err := os.MkdirAll(path.Dir(at), 0o755); err != nil { // #nosec G301 -- as systemd's own folders are
			return err
		}
		if err := writeWhole(at, content, 0o644); err != nil {
			return err
		}
	}
	if _, err := s.run(ctx, systemctl, "daemon-reload"); err != nil {
		return err
	}
	// It is for the start of the server. Begun now, it would wait for who calls this.
	if _, err := s.run(ctx, systemctl, "enable", "--", finishUnit); err != nil {
		return err
	}
	_, err := s.run(ctx, systemctl, "enable", "--now", "--", socketUnit)
	return err
}

// arranged reports whether systemd has what it needs for the places all, and listens.
func (s *Server) arranged(ctx context.Context, all []place) bool {
	for name, content := range unitFiles(all) {
		is, err := os.ReadFile(s.at(path.Join(units, name))) // #nosec G304 -- a name of our own
		if err != nil || string(is) != content {
			return false
		}
	}
	said, err := s.run(ctx, systemctl, "is-active", "--", socketUnit)
	return err == nil && strings.TrimSpace(said) == "active"
}

// writeWhole puts content into the file at, all of it or nothing.
func writeWhole(at, content string, mode fs.FileMode) error {
	half := at + ".new"
	if err := os.Remove(half); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(half, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- a name of our own, in a folder of root's
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err := errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(half, at)
}
