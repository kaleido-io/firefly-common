// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ffnet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/hyperledger-firefly/common/pkg/i18n"
	"github.com/hyperledger-firefly/common/pkg/log"
	"golang.org/x/net/idna"
)

// NewDialer builds a *net.Dialer with the CIDR denylist (NewDialControl) and the DNS resolver, if any.
// The caller sets Timeout and KeepAlive for its protocol.
// For the host name rules, wrap its DialContext with NewGuard(...).WrapDialContext.
func NewDialer(ctx context.Context, cfg *Config, resolver *net.Resolver) (*net.Dialer, error) {
	control, err := NewDialControl(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &net.Dialer{
		Resolver: resolver,
		Control:  control,
	}, nil
}

type DialControl func(network, address string, c syscall.RawConn) error

// NewDialControl builds a net.Dialer Control function that rejects connections to any address
// inside the effective CIDR denylist. It runs after DNS resolution
// against the actual resolved IP, so it also defeats DNS-rebinding and literal-IP bypasses.
// Returns (nil, nil) when the effective denylist is empty (no restrictions).
func NewDialControl(ctx context.Context, cfg *Config) (DialControl, error) {
	if len(cfg.CIDRDenylist) == 0 {
		return nil, nil
	}
	denied, err := parseCIDRs(ctx, cfg.CIDRDenylist)
	if err != nil {
		return nil, err
	}
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		ip := net.ParseIP(host)
		if ip == nil {
			// Control is always invoked with a resolved IP literal; if it isn't one, fail
			// closed rather than allow an unexpected target through.
			return i18n.NewError(ctx, i18n.MsgConnectionToCIDRBlocked, address, "unparseable address")
		}
		for _, ipNet := range denied {
			if ipNet.Contains(ip) {
				return i18n.NewError(ctx, i18n.MsgConnectionToCIDRBlocked, ip.String(), ipNet.String())
			}
		}
		return nil
	}, nil
}

// parseCIDRs returns an error for the first entry that is not a valid CIDR.
func parseCIDRs(ctx context.Context, entries []string) ([]*net.IPNet, error) {
	denied := make([]*net.IPNet, 0, len(entries))
	for _, entry := range entries {
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, i18n.NewError(ctx, i18n.MsgInvalidCIDR, entry)
		}
		denied = append(denied, ipNet)
	}
	return denied, nil
}

// DialContextFunc has the signature of net.Dialer.DialContext.
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ProxyFunc has the signature of http.Transport.Proxy.
type ProxyFunc func(req *http.Request) (*url.URL, error)

// Guard applies the host name rules of the net config to outbound connections.
// A nil Guard applies no rules.
type Guard struct {
	exact         map[string]struct{} // entries that block the domain itself
	suffixes      map[string]struct{} // entries that block all subdomains
	cidrs         []*net.IPNet        // checked against IP literal hosts
	absoluteNames bool                // true: no DNS search domains
}

// NewGuard returns nil when the config sets no rules.
func NewGuard(ctx context.Context, cfg *Config) (*Guard, error) {
	if len(cfg.DomainDenylist) == 0 && len(cfg.CIDRDenylist) == 0 && !cfg.DisableSearchDomains {
		return nil, nil
	}
	cidrs, err := parseCIDRs(ctx, cfg.CIDRDenylist)
	if err != nil {
		return nil, err
	}
	g := &Guard{
		exact:    map[string]struct{}{},
		suffixes: map[string]struct{}{},
		cidrs:    cidrs,
		// A domain denylist always disables search domains, so the checked name is the resolved name.
		absoluteNames: cfg.DisableSearchDomains || len(cfg.DomainDenylist) > 0,
	}
	for _, entry := range cfg.DomainDenylist {
		name, subdomainsOnly := strings.CutPrefix(strings.TrimSpace(entry), "*.")
		domain, ok := normalizeDomain(name)
		if !ok || !validDomain(domain) {
			return nil, i18n.NewError(ctx, i18n.MsgInvalidDomain, entry)
		}
		if !subdomainsOnly {
			g.exact[domain] = struct{}{}
		}
		g.suffixes[domain] = struct{}{}
	}
	return g, nil
}

// CheckHost returns an error when the rules block host.
// host is a host name or an IP literal, without a port.
func (g *Guard) CheckHost(ctx context.Context, host string) error {
	if g == nil {
		return nil
	}
	if ip := parseIP(host); ip != nil {
		// IP literals skip DNS, so the CIDR denylist applies here
		for _, ipNet := range g.cidrs {
			if ipNet.Contains(ip) {
				log.L(ctx).Debugf("Blocked connection to '%s': in CIDR denylist %s", host, ipNet)
				return g.blocked(ctx, host)
			}
		}
		return nil
	}
	if len(g.suffixes) == 0 {
		return nil
	}
	name, ok := normalizeDomain(host)
	if !ok || g.deniedName(name) {
		// A name that cannot be normalized is blocked
		log.L(ctx).Debugf("Blocked connection to '%s': in domain denylist", host)
		return g.blocked(ctx, host)
	}
	return nil
}

// WrapDialContext applies the rules before each dial.
// With search domains disabled, host names are dialed as fully qualified names.
// A block by the CIDR denylist returns an error that does not contain the resolved IP.
func (g *Guard) WrapDialContext(dial DialContextFunc) DialContextFunc {
	if g == nil {
		return dial
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return dial(ctx, network, address) // net returns the address error
		}
		if err := g.CheckHost(ctx, host); err != nil {
			return nil, err
		}
		if g.absoluteNames && host != "" && !strings.HasSuffix(host, ".") && parseIP(host) == nil {
			address = net.JoinHostPort(host+".", port) // the trailing dot stops search domain expansion
		}
		conn, err := dial(ctx, network, address)
		if isCIDRBlock(err) {
			log.L(ctx).Debugf("Blocked connection to '%s': %s", host, err)
			return nil, g.blocked(ctx, host)
		}
		return conn, err
	}
}

// WrapProxy applies the rules to the target host of each request, before the proxy is chosen.
// A nil proxy means a direct connection.
// Through a proxy, the CIDR denylist applies only to IP literal targets. The proxy resolves host names.
func (g *Guard) WrapProxy(proxy ProxyFunc) ProxyFunc {
	if g == nil {
		return proxy
	}
	return func(req *http.Request) (*url.URL, error) {
		if err := g.CheckHost(req.Context(), req.URL.Hostname()); err != nil {
			return nil, err
		}
		if proxy == nil {
			return nil, nil
		}
		return proxy(req)
	}
}

// blocked is the error for every blocked host. It names only the host.
func (g *Guard) blocked(ctx context.Context, host string) error {
	return i18n.NewError(ctx, i18n.MsgConnectionBlocked, host)
}

// deniedName matches the name and each parent domain of the name.
// The cost is one map lookup for each label, for any size of denylist.
func (g *Guard) deniedName(name string) bool {
	if _, ok := g.exact[name]; ok {
		return true
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			if _, ok := g.suffixes[name[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

// normalizeDomain removes trailing dots, converts Unicode to punycode, and lowercases.
func normalizeDomain(s string) (string, bool) {
	s = strings.TrimRight(s, ".")
	if !isASCII(s) {
		ascii, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", false
		}
		s = ascii
	}
	s = strings.ToLower(s)
	return s, s != ""
}

// validDomain accepts only DNS labels of letters, digits, '-' and '_'.
func validDomain(domain string) bool {
	if len(domain) > 253 || parseIP(domain) != nil {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// parseIP accepts IPv4, IPv6, and IPv6 with a zone. It returns nil for host names.
func parseIP(host string) net.IP {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	return net.IP(addr.WithZone("").AsSlice())
}

func isCIDRBlock(err error) bool {
	var ffErr i18n.FFError
	return errors.As(err, &ffErr) && ffErr.MessageKey() == i18n.MsgConnectionToCIDRBlocked
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
