package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pborman/getopt/v2"
)

type appConfig struct {
	httpProxyAddr   string
	selectProxyMode string
	socks5Addr      string
	socks5User      string
	socks5Pwd       string
	configFile      string
	dnsProxy        bool
	disableDNS      bool
	dnsServer       string
	udpProxy        bool
	disableUDP      bool

	blackIPFile    string
	whiteIPFile    string
	userName       string
	notIgnoreLocal bool
	ignoreLocal    bool
	enableDebugLog bool

	help        bool
	showVersion bool
}

type configSetResult int

const (
	configSetApplied configSetResult = iota
	configSetUnknown
	configSetInvalid
)

// defaultSocks5Addr is the fallback upstream installed by resolve when neither
// a SOCKS5 nor an HTTP proxy is configured.
const defaultSocks5Addr = "127.0.0.1:1080"

// socks5FlagHelp documents the conditional default, which getopt cannot render
// itself because socks5Addr is empty until resolve runs.
const socks5FlagHelp = "SOCKS5 address, e.g.: " + defaultSocks5Addr +
	" or unix:/path/tor.sock (default " + defaultSocks5Addr +
	" when no proxy is configured)"

// defaultConfig returns the static defaults, i.e. the values that do not depend
// on any other setting. Flags and the config file are merged on top of them;
// everything derived from the merged result belongs in resolve.
func defaultConfig() appConfig {
	return appConfig{
		selectProxyMode: "auto",
		dnsServer:       "1.1.1.1:53",
	}
}

// resolve completes the configuration once every source (static defaults,
// flags and the config file) has been merged. It is the single place for
// settings whose value depends on other settings, and it rejects combinations
// that contradict each other.
func (c *appConfig) resolve() error {
	// Install the loopback SOCKS5 fallback only when the user configured no
	// proxy at all and did not select direct mode, so auto/random mode never
	// dials an unrequested SOCKS5 endpoint and offline direct mode never fails.
	if c.selectProxyMode != "direct" && c.socks5Addr == "" && c.httpProxyAddr == "" {
		c.socks5Addr = defaultSocks5Addr
	}

	if c.disableDNS && c.dnsProxy {
		return errors.New("--enable-dns and --disable-dns cannot be used together")
	}
	if c.disableUDP && c.udpProxy {
		return errors.New("--enable-udp and --disable-udp cannot be used together")
	}
	if c.ignoreLocal && c.notIgnoreLocal {
		return errors.New("--ignore-local and --not-ignore-local cannot be used together")
	}
	return nil
}

func (c *appConfig) registerFlags() {
	getopt.FlagLong(&c.httpProxyAddr, "http_proxy", 0, "HTTP proxy address, e.g.: 127.0.0.1:8080 or http://user:pass@127.0.0.1:8080")
	getopt.FlagLong(&c.selectProxyMode, "select_proxy_mode", 0, "Set the mode for select a proxy [auto | random | only_http_proxy | only_socks5 | direct]")
	getopt.FlagLong(&c.socks5Addr, "socks5", 0, socks5FlagHelp)
	getopt.FlagLong(&c.socks5User, "socks5_username", 0, "SOCKS5 username")
	getopt.FlagLong(&c.socks5Pwd, "socks5_password", 0, "SOCKS5 password")
	getopt.FlagLong(&c.dnsProxy, "enable-dns", 0, "Enable DNS proxy for UDP/53 queries")
	getopt.FlagLong(&c.disableDNS, "disable-dns", 0, "Disable DNS proxy")
	getopt.FlagLong(&c.dnsServer, "dns-server", 0, "DNS upstream server address, e.g.: 1.1.1.1:53")
	getopt.FlagLong(&c.udpProxy, "enable-udp", 0, "Enable generic UDP proxy")
	getopt.FlagLong(&c.disableUDP, "disable-udp", 0, "Disable generic UDP proxy")
	getopt.FlagLong(&c.enableDebugLog, "enable-debug-log", 0, "Enable debug log")
	getopt.FlagLong(&c.configFile, "config", 0, "Path to the configuration file")

	getopt.FlagLong(&c.blackIPFile, "blackip-file", 'b', "Destinations in the black-ip-file connect directly")
	getopt.FlagLong(&c.whiteIPFile, "whiteip-file", 'w', "Only redirect traffic whose destination IP is in the white-ip-file")
	getopt.FlagLong(&c.ignoreLocal, "ignore-local", 0, "Ignore loopback and unspecified local destinations (default)")
	getopt.FlagLong(&c.notIgnoreLocal, "not-ignore-local", 'n', "Redirect loopback and unspecified local destinations through the proxy as well")
	getopt.FlagLong(&c.userName, "username", 'u', "Run command as USERNAME handling setuid and/or setgid")
	getopt.FlagLong(&c.help, "help", 'h', "Display this help and exit")
	getopt.FlagLong(&c.showVersion, "version", 0, "Print version information")
}

func (c *appConfig) set(key, val string) configSetResult {
	switch strings.ToLower(key) {
	case "socks5":
		c.socks5Addr = val
	case "socks5_username":
		c.socks5User = val
	case "socks5_password":
		c.socks5Pwd = val
	case "http_proxy":
		c.httpProxyAddr = val
	case "select_proxy_mode":
		c.selectProxyMode = val
	case "dns_proxy", "enable_dns", "enable-dns":
		return setBoolField(&c.dnsProxy, val)
	case "dns_server", "dns-server":
		c.dnsServer = val
	case "udp_proxy", "enable_udp", "enable-udp":
		return setBoolField(&c.udpProxy, val)
	case "blackip_file_path", "blackip-file":
		c.blackIPFile = val
	case "whiteip_file_path", "whiteip-file":
		c.whiteIPFile = val
	case "username":
		c.userName = val
	case "ignore_local":
		if b, ok := parseBool(val); ok {
			c.notIgnoreLocal = !b
		} else {
			return configSetInvalid
		}
	case "not_ignore_local", "not-ignore-local":
		return setBoolField(&c.notIgnoreLocal, val)
	case "enable_debug_log", "enable-debug-log":
		return setBoolField(&c.enableDebugLog, val)
	default:
		return configSetUnknown
	}
	return configSetApplied
}

// parseBool reports the boolean meaning of val and whether it was recognized.
func parseBool(val string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func setBoolField(dst *bool, val string) configSetResult {
	if b, ok := parseBool(val); ok {
		*dst = b
		return configSetApplied
	}
	return configSetInvalid
}

func configKeyOverriddenByFlag(flagset map[string]bool, key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	if flagset[key] {
		return true
	}

	switch strings.ReplaceAll(key, "-", "_") {
	case "blackip_file_path":
		return flagset["blackip-file"]
	case "whiteip_file_path":
		return flagset["whiteip-file"]
	case "ignore_local", "not_ignore_local":
		return flagset["not-ignore-local"] || flagset["ignore-local"]
	case "enable_debug_log":
		return flagset["enable-debug-log"]
	case "dns_proxy", "enable_dns":
		return flagset["enable-dns"] || flagset["disable-dns"]
	case "dns_server":
		return flagset["dns-server"]
	case "udp_proxy", "enable_udp":
		return flagset["enable-udp"] || flagset["disable-udp"]
	default:
		return false
	}
}

func parseLine(line string) (key, val string) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return
	}
	items := strings.SplitN(line, "=", 2)
	if len(items) < 2 {
		return "", ""
	}
	return strings.TrimSpace(items[0]), strings.TrimSpace(items[1])
}

func currentFlagSet() map[string]bool {
	flagset := make(map[string]bool)
	getopt.Visit(func(opt getopt.Option) {
		if longName := opt.LongName(); longName != "" {
			flagset[longName] = true
		}
	})
	return flagset
}

func (c *appConfig) parseConfigFile(path string) error {
	if path == "" {
		path = c.findDefaultConfigPath()
		if path == "" {
			return nil
		}
	}

	file, err := os.Open(path)
	if err != nil {
		if c.enableDebugLog {
			appLogger.Errorf("os.Open(%s) err: %s", path, err.Error())
		}
		return err
	}
	defer file.Close()

	flagset := currentFlagSet()

	sc := bufio.NewScanner(file)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		k, v := parseLine(sc.Text())
		if k == "" || configKeyOverriddenByFlag(flagset, k) {
			continue
		}
		switch c.set(k, v) {
		case configSetUnknown:
			appErrorf("warning: ignore unknown config key %s:%d: %s\n", path, lineNo, k)
		case configSetInvalid:
			appErrorf("warning: ignore invalid config value %s:%d: %s=%s\n", path, lineNo, k, v)
		}
	}
	if err := sc.Err(); err != nil {
		if c.enableDebugLog {
			appLogger.Errorf("scan config %s err: %s", path, err.Error())
		}
		return fmt.Errorf("read config %s: %w", path, err)
	}
	return nil
}

// findDefaultConfigPath searches the conventional locations for a graftcp
// configuration file and returns the first match, or "" when none exists.
func (c *appConfig) findDefaultConfigPath() string {
	var candidates []string
	if exePath, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates,
			filepath.Join(exeDir, "graftcp.conf"),
			filepath.Join(exeDir, "mgraftcp.conf"),
		)
	}

	if xdgConfPath := os.Getenv("XDG_CONFIG_HOME"); xdgConfPath != "" {
		candidates = append(candidates,
			filepath.Join(xdgConfPath, "graftcp", "graftcp.conf"),
			filepath.Join(xdgConfPath, "mgraftcp", "mgraftcp.conf"),
		)
	}
	if homeDir, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(homeDir, ".config", "graftcp", "graftcp.conf"),
			filepath.Join(homeDir, ".config", "mgraftcp", "mgraftcp.conf"),
		)
	}
	candidates = append(candidates, "/etc/graftcp/graftcp.conf", "/etc/mgraftcp/mgraftcp.conf")

	for _, p := range candidates {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		if c.enableDebugLog {
			appLogger.Infof("find config: %s", p)
		}
		return p
	}
	return ""
}

func (c appConfig) clientArgs(port int, dnsPort int, dnsPort6 int, udpPort int, args []string) []string {
	fixArgs := []string{os.Args[0], "-p", strconv.Itoa(port)}
	if c.dnsProxy {
		fixArgs = append(fixArgs, "--dns-port", strconv.Itoa(dnsPort))
		if dnsPort6 > 0 {
			fixArgs = append(fixArgs, "--dns6-port", strconv.Itoa(dnsPort6))
		}
	}
	if c.udpProxy {
		fixArgs = append(fixArgs, "--udp-port", strconv.Itoa(udpPort))
	}
	if c.blackIPFile != "" {
		fixArgs = append(fixArgs, "-b", c.blackIPFile)
	}
	if c.whiteIPFile != "" {
		fixArgs = append(fixArgs, "-w", c.whiteIPFile)
	}
	if c.userName != "" {
		fixArgs = append(fixArgs, "-u", c.userName)
	}
	if c.notIgnoreLocal {
		fixArgs = append(fixArgs, "-n")
	}
	fixArgs = append(fixArgs, "--")
	return append(fixArgs, args...)
}
