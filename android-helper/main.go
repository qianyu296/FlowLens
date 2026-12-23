// The helper runs only inside an explicitly connected, rooted MuMu instance.
// It redirects application TCP traffic, retaining the original destination
// and undoing only the rules created for its own capture session.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const originalDestination = 80 // SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST
const appUIDs = "10000-2147483647"

type session struct {
	token, oldProxy, directory string
	proxyPort                  int
}

func (s session) chain() string { return "FL_" + s.token[:16] }
func (s session) proxyAddress() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.proxyPort))
}

func iptables(family string, args ...string) error {
	cmd := exec.Command("/system/bin/"+family, append([]string{"-w", "3", "-t", "nat"}, args...)...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", family, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (s session) jump() []string {
	return []string{"-p", "tcp", "-m", "owner", "--uid-owner", appUIDs, "-j", s.chain()}
}

func (s session) removeRules(family string) error {
	if family == "ip6tables" {
		if _, err := os.Stat("/system/bin/ip6tables"); os.IsNotExist(err) {
			return nil
		}
	}
	if err := iptables(family, "-S", s.chain()); err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "no chain/target/match by that name") || strings.Contains(message, "table does not exist") {
			return nil
		}
		return err
	}
	_ = iptables(family, append([]string{"-D", "OUTPUT"}, s.jump()...)...)
	if err := iptables(family, "-F", s.chain()); err != nil {
		return err
	}
	return iptables(family, "-X", s.chain())
}

func (s session) addRules(family string, port int) (err error) {
	if err = iptables(family, "-N", s.chain()); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = s.removeRules(family)
		}
	}()
	excluded := []string{"127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"}
	if family == "ip6tables" {
		excluded = []string{"::1/128", "fe80::/10", "ff00::/8"}
	}
	// MuMu kernels do not consistently provide the addrtype or multiport
	// netfilter extensions. Enumerate this device's addresses and use standard
	// TCP destination-port matches instead.
	addresses, addressErr := net.InterfaceAddrs()
	if addressErr != nil {
		return addressErr
	}
	for _, address := range addresses {
		ip, _, parseErr := net.ParseCIDR(address.String())
		if parseErr != nil || ip.IsLoopback() {
			continue
		}
		if v4 := ip.To4(); v4 != nil && family == "iptables" {
			excluded = append(excluded, v4.String()+"/32")
		} else if v4 == nil && family == "ip6tables" {
			excluded = append(excluded, ip.String()+"/128")
		}
	}
	for _, target := range excluded {
		if err = iptables(family, "-A", s.chain(), "-d", target, "-j", "RETURN"); err != nil {
			return err
		}
	}
	for _, dstPort := range []string{"80", "443"} {
		if err = iptables(family, "-A", s.chain(), "-p", "tcp", "--dport", dstPort, "-j", "REDIRECT", "--to-ports", strconv.Itoa(port)); err != nil {
			return err
		}
	}
	return iptables(family, append([]string{"-I", "OUTPUT", "1"}, s.jump()...)...)
}

func (s session) restoreProxy() {
	current, err := exec.Command("/system/bin/settings", "get", "global", "http_proxy").Output()
	if err != nil || strings.TrimSpace(string(current)) != s.proxyAddress() {
		return
	}
	if s.oldProxy == "null" || s.oldProxy == ":0" {
		_ = exec.Command("/system/bin/settings", "put", "global", "http_proxy", ":0").Run()
		_ = exec.Command("/system/bin/settings", "delete", "global", "http_proxy").Run()
	} else {
		_ = exec.Command("/system/bin/settings", "put", "global", "http_proxy", s.oldProxy).Run()
	}
}

func (s session) cleanup() error {
	err := errors.Join(s.removeRules("iptables"), s.removeRules("ip6tables"))
	s.restoreProxy()
	_ = os.Remove(filepath.Join(s.directory, "ready"))
	_ = os.Remove(filepath.Join(s.directory, "ready.tmp"))
	return err
}

func (s session) stop() error {
	_ = os.WriteFile(filepath.Join(s.directory, "stop"), nil, 0600)
	pidFile := filepath.Join(s.directory, "pid")
	if data, err := os.ReadFile(pidFile); err == nil {
		pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		if pid > 1 {
			proc := fmt.Sprintf("/proc/%d/cmdline", pid)
			if args, err := os.ReadFile(proc); err == nil && strings.Contains(string(args), "\x00--token\x00"+s.token+"\x00") {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				for i := 0; i < 50; i++ {
					if _, err := os.ReadFile(pidFile); os.IsNotExist(err) {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				if _, err := os.Stat(pidFile); err == nil {
					return errors.Join(s.cleanup(), errors.New("capture process is stopping"))
				}
			}
		}
		_ = os.Remove(pidFile)
	}
	return s.cleanup()
}

func destination(conn *net.TCPConn, ipv6 bool) (string, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}
	var data [128]byte
	length := uint32(len(data))
	level := uintptr(syscall.IPPROTO_IP)
	if ipv6 {
		level = syscall.IPPROTO_IPV6
	}
	var callErr syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, callErr = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, level, originalDestination,
			uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&length)), 0)
	})
	if err != nil {
		return "", err
	}
	if callErr != 0 {
		return "", callErr
	}
	if length < 8 {
		return "", errors.New("invalid original destination")
	}
	port := int(binary.BigEndian.Uint16(data[2:4]))
	var ip net.IP
	if ipv6 && length >= 24 {
		ip = net.IP(data[8:24])
	} else if !ipv6 {
		ip = net.IP(data[4:8])
	}
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || (port != 80 && port != 443) {
		return "", errors.New("unsupported original destination")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func (s session) connect(target string) (net.Conn, *bufio.Reader, error) {
	conn, err := net.DialTimeout("tcp", s.proxyAddress(), 3*time.Second)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-FlowLens-Transparent: %s\r\n\r\n", target, target, s.token)
	reader := bufio.NewReader(conn)
	if err == nil {
		var response *http.Response
		response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err == nil && response.StatusCode != http.StatusOK {
			err = fmt.Errorf("capture returned %d", response.StatusCode)
		}
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, nil
}

func relay(client *net.TCPConn, upstream net.Conn, upstreamReader io.Reader) {
	defer upstream.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstreamReader)
	_ = client.CloseWrite()
	_ = client.CloseRead()
	wg.Wait()
}

func (s session) handle(client *net.TCPConn, ipv6 bool) {
	defer client.Close()
	target, err := destination(client, ipv6)
	if err != nil {
		return
	}
	upstream, reader, err := s.connect(target)
	if err == nil {
		relay(client, upstream, reader)
		return
	}
	// No bytes from the app have been consumed yet. A failed proxy handshake
	// can safely fall back to the original network path instead of blocking.
	upstream, err = net.DialTimeout("tcp", target, 15*time.Second)
	if err == nil {
		relay(client, upstream, upstream)
	}
}

func (s session) accept(listener *net.TCPListener, ipv6 bool, slots chan struct{}) {
	for {
		client, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); s.handle(client, ipv6) }()
		default:
			_ = client.Close()
		}
	}
}

func (s session) ping() bool {
	conn, err := net.DialTimeout("tcp", s.proxyAddress(), 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /ping HTTP/1.1\r\nHost: flowlens.local\r\nX-FlowLens-Transparent: %s\r\nConnection: close\r\n\r\n", s.token); err != nil {
		return false
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return false
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 128))
	return err == nil && response.StatusCode == http.StatusOK && string(body) == "FlowLens ready"
}

// Linux conntrack only applies a NAT redirect to new connections. Track the
// application sockets that already existed at attach time so the desktop can
// accurately describe the initial coverage without interrupting active work.
func existingConnections() map[string]struct{} {
	connections := make(map[string]struct{})
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 || fields[3] != "01" {
				continue
			}
			uid, err := strconv.Atoi(fields[7])
			if err != nil || uid < 10000 {
				continue
			}
			address, port, found := strings.Cut(fields[2], ":")
			if !found || (port != "0050" && port != "01BB") {
				continue
			}
			ip, err := hex.DecodeString(address)
			if err != nil || (len(ip) != 4 && len(ip) != 16) {
				continue
			}
			for i := 0; i < len(ip); i += 4 {
				ip[i], ip[i+3] = ip[i+3], ip[i]
				ip[i+1], ip[i+2] = ip[i+2], ip[i+1]
			}
			if net.IP(ip).IsLoopback() || net.IP(ip).IsUnspecified() {
				continue
			}
			if fields[9] != "0" {
				connections[fields[9]] = struct{}{}
			}
		}
		_ = file.Close()
	}
	return connections
}

func (s session) run(ctx context.Context) error {
	pidFile := filepath.Join(s.directory, "pid")
	pid, err := os.OpenFile(pidFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(pid, os.Getpid())
	_ = pid.Close()
	defer os.Remove(pidFile)
	if err != nil {
		return err
	}
	if !s.ping() {
		return errors.New("desktop capture endpoint unavailable")
	}
	listener4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener4.Close()
	port := listener4.Addr().(*net.TCPAddr).Port
	listener6, err6 := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if listener6 != nil {
		defer listener6.Close()
	}
	// Keep accepting redirected connections (which fall back to the original
	// destination) until our rules have actually been removed. A transient
	// xtables failure must never leave a redirect pointing at a dead listener.
	defer func() {
		for {
			if err := s.cleanup(); err == nil {
				return
			} else {
				fmt.Fprintln(os.Stderr, "retrying capture rule cleanup:", err)
			}
			time.Sleep(2 * time.Second)
		}
	}()
	if _, err := os.Stat(filepath.Join(s.directory, "stop")); err == nil {
		return errors.New("session stopped")
	}
	oldConnections := existingConnections()
	if err := s.addRules("iptables", port); err != nil {
		return err
	}
	if err6 == nil {
		err6 = s.addRules("ip6tables", port)
	}
	status := "ipv4"
	if err6 == nil {
		status = "ipv4 ipv6"
	} else {
		fmt.Fprintln(os.Stderr, "IPv6 transparent capture unavailable:", err6)
	}
	slots := make(chan struct{}, 512)
	go s.accept(listener4, false, slots)
	if err6 == nil {
		go s.accept(listener6, true, slots)
	}
	ready := filepath.Join(s.directory, "ready")
	showStatus := func() error {
		temp := ready + ".tmp"
		if err := os.WriteFile(temp, []byte(fmt.Sprintf("%s old=%d", status, len(oldConnections))), 0600); err != nil {
			return err
		}
		return os.Rename(temp, ready)
	}
	if err := showStatus(); err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(s.directory, "stop")); err == nil {
				return nil
			}
			if s.ping() {
				failures = 0
			} else {
				failures++
			}
			if failures >= 3 {
				return errors.New("desktop capture connection lost")
			}
			if len(oldConnections) > 0 {
				current := existingConnections()
				for inode := range oldConnections {
					if _, exists := current[inode]; !exists {
						delete(oldConnections, inode)
					}
				}
				_ = showStatus()
			}
		}
	}
}

func main() {
	var s session
	var cleanup bool
	flag.StringVar(&s.token, "token", "", "capture session")
	flag.StringVar(&s.oldProxy, "old-proxy", "null", "previous Android proxy")
	flag.StringVar(&s.directory, "directory", "", "root-owned session directory")
	flag.IntVar(&s.proxyPort, "proxy-port", 0, "ADB reverse endpoint")
	flag.BoolVar(&cleanup, "cleanup", false, "remove this capture session's rules")
	version := flag.Bool("version", false, "print helper version")
	flag.Parse()
	if *version {
		fmt.Println("flowlens-android-helper 1")
		return
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(s.token) || s.proxyPort < 1 || s.proxyPort > 65535 ||
		!regexp.MustCompile(`^[a-zA-Z0-9.\-:_\[\]]+$`).MatchString(s.oldProxy) || s.directory != "/data/local/tmp/flowlens-"+s.token[:16] {
		fmt.Fprintln(os.Stderr, "invalid capture session")
		os.Exit(2)
	}
	var err error
	if cleanup {
		err = s.stop()
	} else {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		err = s.run(ctx)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
