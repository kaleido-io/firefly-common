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
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hyperledger-firefly/common/pkg/config"
	"github.com/hyperledger-firefly/common/pkg/ffdns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

var utConf = config.RootSection("net_unit_tests")

var testSSRDenylist = []string{
	"0.0.0.0/8",            // unspecified / "this host" (RFC 1122)
	"127.0.0.0/8",          // IPv4 loopback
	"169.254.0.0/16",       // IPv4 link-local, incl. cloud metadata 169.254.169.254
	"10.0.0.0/8",           // IPv4 private RFC1918
	"172.16.0.0/12",        // IPv4 private RFC1918
	"192.168.0.0/16",       // IPv4 private RFC1918
	"100.64.0.0/10",        // IPv4 CGNAT
	"224.0.0.0/4",          // IPv4 multicast
	"240.0.0.0/4",          // IPv4 reserved (incl. 255.255.255.255 broadcast)
	"fc00::/7",             // IPv6 ULA
	"fe00::/8",             // IPv6 private RFC4193
	"ff00::/8",             // IPv6 reserved
	"::ffff:127.0.0.1/128", // IPv4-mapped IPv6 loopback
	"::1/128",              // IPv6 loopback
	"::/0",                 // IPv6 unspecified
	"::/128",               // IPv6 unspecified
}

func resetConf() {
	config.RootConfigReset()
	InitConfig(utConf)
}

func TestNewDialControlEmptyByDefault(t *testing.T) {
	// No denylist configured => no egress restriction at all
	control, err := NewDialControl(context.Background(), &Config{})
	require.NoError(t, err)
	assert.Nil(t, control)
}

func TestNewDialControlSSRFDenylist(t *testing.T) {
	// The test denylist blocks every reserved/internal category
	control, err := NewDialControl(context.Background(), &Config{CIDRDenylist: testSSRDenylist})
	require.NoError(t, err)
	require.NotNil(t, control)

	assert.Error(t, control("tcp", "127.0.0.1:8080", nil))     // loopback
	assert.Error(t, control("tcp", "169.254.169.254:80", nil)) // cloud metadata
	assert.Error(t, control("tcp", "0.0.0.0:80", nil))         // unspecified
	assert.Error(t, control("tcp", "[::1]:443", nil))          // IPv6 loopback
	assert.Error(t, control("tcp", "[fd00:ec2::254]:80", nil)) // AWS IMDS IPv6
	assert.Error(t, control("tcp", "224.0.0.1:80", nil))       // IPv4 multicast
	assert.Error(t, control("tcp", "255.255.255.255:80", nil)) // IPv4 broadcast (reserved)
	assert.Error(t, control("tcp", "240.0.0.1:80", nil))       // IPv4 reserved
	assert.Error(t, control("tcp", "[ff02::1]:80", nil))       // IPv6 multicast
	assert.Error(t, control("tcp", "10.1.2.3:80", nil))        // RFC1918 private
	assert.Error(t, control("tcp", "192.168.1.5:80", nil))     // RFC1918 private
	assert.Error(t, control("tcp", "100.64.1.1:80", nil))      // CGNAT
	assert.Error(t, control("tcp", "[fc00::1]:80", nil))       // IPv6 ULA

	// Public addresses still allowed
	assert.NoError(t, control("tcp", "8.8.8.8:443", nil))

	// IPv4-mapped IPv6 loopback is normalized and still blocked
	assert.Error(t, control("tcp", "[::ffff:127.0.0.1]:80", nil))
}

func TestNewDialControlCloudMetadataOnly(t *testing.T) {
	// The minimal protection: block only the cloud metadata endpoints
	cloudMetadataCIDRs := []string{
		"169.254.169.254/32",
		"fd00:ec2::254/128",
	}
	control, err := NewDialControl(context.Background(), &Config{CIDRDenylist: cloudMetadataCIDRs})
	require.NoError(t, err)
	require.NotNil(t, control)

	assert.Error(t, control("tcp", "169.254.169.254:80", nil)) // metadata blocked
	assert.Error(t, control("tcp", "[fd00:ec2::254]:80", nil)) // IMDS IPv6 blocked
	assert.NoError(t, control("tcp", "127.0.0.1:80", nil))     // loopback reachable
	assert.NoError(t, control("tcp", "169.254.1.1:80", nil))   // other link-local reachable
}

func TestNewDialControlOverride(t *testing.T) {
	// Explicit empty list disables denylisting entirely
	control, err := NewDialControl(context.Background(), &Config{CIDRDenylist: []string{}})
	require.NoError(t, err)
	assert.Nil(t, control)

	// A custom list is used exactly as given
	ipv4PrivateCIDRs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	control, err = NewDialControl(context.Background(), &Config{CIDRDenylist: ipv4PrivateCIDRs})
	require.NoError(t, err)
	require.NotNil(t, control)
	assert.Error(t, control("tcp", "10.1.2.3:80", nil))    // in list
	assert.NoError(t, control("tcp", "127.0.0.1:80", nil)) // not in list
}

func TestNewDialControlInvalidCIDR(t *testing.T) {
	_, err := NewDialControl(context.Background(), &Config{CIDRDenylist: []string{"not-a-cidr"}})
	assert.Regexp(t, "FF00260", err)
}

func TestDialControlBlocksUnparseableAddress(t *testing.T) {
	control, err := NewDialControl(context.Background(), &Config{CIDRDenylist: testSSRDenylist})
	require.NoError(t, err)
	// Fail closed if an address somehow isn't a resolved IP literal
	assert.Regexp(t, "FF00261", control("tcp", "not-an-ip:80", nil))
}

func TestDialControlBareIPNoPort(t *testing.T) {
	// Addresses without a port still resolve their IP (SplitHostPort error fallback)
	control, err := NewDialControl(context.Background(), &Config{CIDRDenylist: testSSRDenylist})
	require.NoError(t, err)
	assert.Error(t, control("tcp", "127.0.0.1", nil))       // blocked
	assert.NoError(t, control("tcp", "8.8.8.8", nil))       // allowed
	assert.Error(t, control("tcp", "169.254.169.254", nil)) // metadata blocked
}

func TestNewDialerEndToEndBlocks(t *testing.T) {
	// The guard fires through a real net.Dialer dial, before any connection is made
	loopbackCIDRs := []string{
		"127.0.0.0/8",
	}
	d, err := NewDialer(context.Background(), &Config{CIDRDenylist: loopbackCIDRs}, nil)
	require.NoError(t, err)
	require.NotNil(t, d.Control)
	_, err = d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	assert.Regexp(t, "FF00261", err)
}

func TestNewDialerAllowsAndConnects(t *testing.T) {
	// With the denylist disabled, the dialer connects normally to a loopback listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		if conn, acceptErr := ln.Accept(); acceptErr == nil {
			_ = conn.Close()
		}
	}()

	d, err := NewDialer(context.Background(), &Config{CIDRDenylist: []string{}}, nil)
	require.NoError(t, err)
	assert.Nil(t, d.Control)
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	require.NoError(t, err)
	require.NotNil(t, conn)
	_ = conn.Close()
}

func TestConfigKeysDocumented(t *testing.T) {
	// Initialize the net config as a subsection (as ffresty does), then generate the config
	// markdown for every known key. This panics if any key is missing a translation, guarding
	// against the "Translation for config key '...net.cidrDenylist' was not found" regression.
	config.RootConfigReset()
	InitConfig(config.RootSection("backend").SubSection("net"))

	assert.NotPanics(t, func() {
		_, err := config.GenerateConfigMarkdown(context.Background(), "", config.GetKnownKeys())
		assert.NoError(t, err)
	})
}

func TestGenerateConfigDenylistFromConfig(t *testing.T) {
	resetConf()
	ipv4PrivateCIDRs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	utConf.Set(NetCIDRDenylist, ipv4PrivateCIDRs)
	cfg, err := GenerateConfig(utConf)
	require.NoError(t, err)
	assert.Equal(t, ipv4PrivateCIDRs, cfg.CIDRDenylist)

	control, err := NewDialControl(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, control)
	assert.Error(t, control("tcp", "10.1.2.3:80", nil))    // configured entry blocked
	assert.NoError(t, control("tcp", "127.0.0.1:80", nil)) // loopback not in the configured list
}

func TestNewDialer(t *testing.T) {
	// SSRF denylist => dialer with the egress guard wired (resolver nil since no DNS servers)
	d, err := NewDialer(context.Background(), &Config{CIDRDenylist: testSSRDenylist}, nil)
	require.NoError(t, err)
	require.NotNil(t, d)
	assert.Nil(t, d.Resolver)
	require.NotNil(t, d.Control)
	assert.Error(t, d.Control("tcp", "127.0.0.1:80", nil))

	resolver := ffdns.NewResolverWithConfig(&ffdns.Config{Servers: []string{"8.8.8.8"}})
	// DNS servers => resolver attached; no denylist => no control
	d, err = NewDialer(context.Background(), &Config{}, resolver)
	require.NoError(t, err)
	require.NotNil(t, d.Resolver)
	assert.Nil(t, d.Control)

	// Invalid CIDR propagates as an error
	_, err = NewDialer(context.Background(), &Config{CIDRDenylist: []string{"bad"}}, resolver)
	assert.Regexp(t, "FF00260", err)
}

func TestGenerateConfigDenylistSemantics(t *testing.T) {
	// Unset cidrDenylist => empty, no guard
	resetConf()
	cfg, err := GenerateConfig(utConf)
	require.NoError(t, err)
	assert.Empty(t, cfg.CIDRDenylist)
	control, err := NewDialControl(context.Background(), cfg)
	require.NoError(t, err)
	assert.Nil(t, control)

	// Configured denylist => guard active
	resetConf()
	utConf.Set(NetCIDRDenylist, testSSRDenylist)
	cfg, err = GenerateConfig(utConf)
	require.NoError(t, err)
	assert.NotEmpty(t, cfg.CIDRDenylist)
	control, err = NewDialControl(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, control)
	assert.Error(t, control("tcp", "127.0.0.1:80", nil))
}

const errBlocked = "FF00263"
const errInvalidDomain = "FF00262"

// fakeDNS is a UDP DNS server that answers A queries from a fixed table and records each query name.
type fakeDNS struct {
	addr    string
	records map[string][4]byte // fully qualified name -> IPv4
	mux     sync.Mutex
	queries []string
}

func newFakeDNS(t *testing.T, records map[string]string) *fakeDNS {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	f := &fakeDNS{addr: pc.LocalAddr().String(), records: map[string][4]byte{}}
	for name, ip := range records {
		f.records[name] = [4]byte(net.ParseIP(ip).To4())
	}
	go f.serve(pc)
	return f
}

func (f *fakeDNS) serve(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return // listener closed
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		name := strings.ToLower(q.Name.String())
		f.mux.Lock()
		f.queries = append(f.queries, name)
		f.mux.Unlock()

		ip, found := f.records[name]
		rcode := dnsmessage.RCodeSuccess
		if !found {
			rcode = dnsmessage.RCodeNameError // NXDOMAIN
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, Authoritative: true, RecursionAvailable: true, RCode: rcode})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		if found && q.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
		}
		if msg, err := b.Finish(); err == nil {
			_, _ = pc.WriteTo(msg, from)
		}
	}
}

// names returns the distinct names queried so far.
func (f *fakeDNS) names() []string {
	f.mux.Lock()
	defer f.mux.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, q := range f.queries {
		if !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// guardedDialer builds the dial chain that ffresty and wsclient use: resolver, CIDR control, guard.
func guardedDialer(t *testing.T, cfg *Config, dns *fakeDNS) DialContextFunc {
	resolver := ffdns.NewResolverWithConfig(&ffdns.Config{Servers: []string{dns.addr}})
	d, err := NewDialer(context.Background(), cfg, resolver)
	require.NoError(t, err)
	g, err := NewGuard(context.Background(), cfg)
	require.NoError(t, err)
	dial := g.WrapDialContext(d.DialContext)
	// Bound each dial, so a dial that is not blocked fails fast
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return dial(ctx, network, address)
	}
}

// recordingDial records each address and never connects.
func recordingDial(addrs *[]string) DialContextFunc {
	return func(_ context.Context, _, address string) (net.Conn, error) {
		*addrs = append(*addrs, address)
		return nil, errors.New("recorded")
	}
}

func newTestGuard(t *testing.T, cfg *Config) *Guard {
	g, err := NewGuard(context.Background(), cfg)
	require.NoError(t, err)
	return g
}

func TestGuardNilWhenNoRules(t *testing.T) {
	g, err := NewGuard(context.Background(), &Config{})
	require.NoError(t, err)
	assert.Nil(t, g)

	// A nil guard passes everything through
	var addrs []string
	_, _ = g.WrapDialContext(recordingDial(&addrs))(context.Background(), "tcp", "db:5432")
	assert.Equal(t, []string{"db:5432"}, addrs)
	assert.NoError(t, g.CheckHost(context.Background(), "anything.example"))
}

func TestGuardInvalidDomainEntries(t *testing.T) {
	for _, entry := range []string{
		"",
		"*",
		"*.",
		"a.*.example",
		"a..example",
		"10.0.0.1",
		"::1",
		"http://internal.example",
		"internal.example:80",
		"internal.example/path",
		"bad host.example",
	} {
		_, err := NewGuard(context.Background(), &Config{DomainDenylist: []string{entry}})
		assert.Regexp(t, errInvalidDomain, err, "entry %q", entry)
	}
}

func TestGuardBareEntryBlocksDomainAndAllSubdomains(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"internal.example"}})
	ctx := context.Background()

	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "internal.example"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "db.internal.example"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "a.b.c.d.internal.example"))

	// Look-alike names are not blocked
	assert.NoError(t, g.CheckHost(ctx, "notinternal.example"))
	assert.NoError(t, g.CheckHost(ctx, "internal.example.com"))
	assert.NoError(t, g.CheckHost(ctx, "internal.examplex"))
	assert.NoError(t, g.CheckHost(ctx, "example"))
}

func TestGuardWildcardEntryBlocksSubdomainsOnly(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"*.corp.example"}})
	ctx := context.Background()

	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "db.corp.example"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "a.b.corp.example"))
	assert.NoError(t, g.CheckHost(ctx, "corp.example"))
}

func TestGuardNormalizesHostNames(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"Internal.Example.", "bücher.example"}})
	ctx := context.Background()

	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "internal.example."))     // fully qualified
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "internal.example.."))    // extra trailing dots
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "DB.INTERNAL.example"))   // case
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "xn--bcher-kva.example")) // punycode of a unicode entry
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "BÜCHER.example"))        // unicode host
}

func TestGuardBlocksCloudMetadataNames(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"internal"}})
	ctx := context.Background()

	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "metadata.google.internal"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "instance-data.ec2.internal"))
	assert.NoError(t, g.CheckHost(ctx, "internal.example"))
}

func TestGuardCheckHostIPLiteralsUseCIDRDenylist(t *testing.T) {
	g := newTestGuard(t, &Config{CIDRDenylist: []string{"169.254.0.0/16", "fd00:ec2::254/128", "fe80::/10"}})
	ctx := context.Background()

	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "169.254.169.254"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "::ffff:169.254.169.254")) // IPv4-mapped IPv6
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "fd00:ec2::254"))
	assert.Regexp(t, errBlocked, g.CheckHost(ctx, "fe80::1%eth0")) // zone
	assert.NoError(t, g.CheckHost(ctx, "8.8.8.8"))
}

func TestGuardDialBlocksDeniedHostBeforeDial(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"internal.example"}})
	var addrs []string
	_, err := g.WrapDialContext(recordingDial(&addrs))(context.Background(), "tcp", "db.internal.example:5432")
	assert.Regexp(t, errBlocked, err)
	assert.Empty(t, addrs)
}

func TestGuardDialMakesHostNamesFullyQualified(t *testing.T) {
	for name, cfg := range map[string]*Config{
		"disableSearchDomains": {DisableSearchDomains: true},
		"domainDenylist":       {DomainDenylist: []string{"internal.example"}}, // implies disableSearchDomains
	} {
		t.Run(name, func(t *testing.T) {
			var addrs []string
			dial := newTestGuard(t, cfg).WrapDialContext(recordingDial(&addrs))
			for _, addr := range []string{"db:5432", "db.other.example:80", "db.other.example.:80", "10.0.0.1:80", "[::1]:443"} {
				_, _ = dial(context.Background(), "tcp", addr)
			}
			assert.Equal(t, []string{"db.:5432", "db.other.example.:80", "db.other.example.:80", "10.0.0.1:80", "[::1]:443"}, addrs)
		})
	}
}

func TestGuardDialKeepsSearchDomainsWithOnlyCIDRDenylist(t *testing.T) {
	var addrs []string
	dial := newTestGuard(t, &Config{CIDRDenylist: []string{"10.0.0.0/8"}}).WrapDialContext(recordingDial(&addrs))
	_, _ = dial(context.Background(), "tcp", "db:5432")
	assert.Equal(t, []string{"db:5432"}, addrs)
}

func TestGuardDialQueriesOnlyTheFullyQualifiedName(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	dns := newFakeDNS(t, map[string]string{"svc.": "127.0.0.1"})
	dial := guardedDialer(t, &Config{DisableSearchDomains: true}, dns)

	conn, err := dial(context.Background(), "tcp", net.JoinHostPort("svc", port))
	require.NoError(t, err)
	_ = conn.Close()
	// No search domain is appended to the short name
	assert.Equal(t, []string{"svc."}, dns.names())
}

func TestGuardDialDeniedHostSendsNoDNSQuery(t *testing.T) {
	dns := newFakeDNS(t, map[string]string{"db.internal.example.": "10.1.2.3"})
	dial := guardedDialer(t, &Config{DomainDenylist: []string{"internal.example"}}, dns)

	_, err := dial(context.Background(), "tcp", "db.internal.example:5432")
	assert.Regexp(t, errBlocked, err)
	assert.Empty(t, dns.names())
}

func TestGuardDialCIDRBlockDoesNotShowResolvedIP(t *testing.T) {
	dns := newFakeDNS(t, map[string]string{"db.private.example.": "10.1.2.3"})
	dial := guardedDialer(t, &Config{CIDRDenylist: []string{"10.0.0.0/8"}}, dns)

	_, err := dial(context.Background(), "tcp", "db.private.example:5432")
	require.Error(t, err)
	assert.Regexp(t, errBlocked, err)
	assert.Contains(t, err.Error(), "db.private.example")
	assert.NotContains(t, err.Error(), "10.1.2.3")
	assert.NotContains(t, err.Error(), "10.0.0.0/8")
}

func TestGuardDialCIDRBlocksCloudMetadataByName(t *testing.T) {
	dns := newFakeDNS(t, map[string]string{"metadata.cloud.example.": "169.254.169.254"})
	dial := guardedDialer(t, &Config{CIDRDenylist: []string{"169.254.0.0/16"}}, dns)

	_, err := dial(context.Background(), "tcp", "metadata.cloud.example:80")
	assert.Regexp(t, errBlocked, err)
	assert.NotContains(t, err.Error(), "169.254.169.254")
}

func TestGuardProxyChecksTargetHost(t *testing.T) {
	g := newTestGuard(t, &Config{
		DomainDenylist: []string{"internal.example"},
		CIDRDenylist:   []string{"169.254.0.0/16"},
	})
	proxyURL, _ := url.Parse("http://proxy.example:3128")
	calls := 0
	proxy := g.WrapProxy(func(*http.Request) (*url.URL, error) {
		calls++
		return proxyURL, nil
	})

	for _, target := range []string{
		"http://db.internal.example/",
		"https://DB.Internal.Example.:8443/x",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::ffff:169.254.169.254]/",
	} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		_, err := proxy(req)
		assert.Regexp(t, errBlocked, err, target)
	}
	assert.Zero(t, calls)

	// Allowed targets use the configured proxy
	req, _ := http.NewRequest(http.MethodGet, "http://public.example/", nil)
	u, err := proxy(req)
	require.NoError(t, err)
	assert.Equal(t, proxyURL, u)
}

func TestGuardProxyNilInnerMeansDirect(t *testing.T) {
	proxy := newTestGuard(t, &Config{DomainDenylist: []string{"internal.example"}}).WrapProxy(nil)
	require.NotNil(t, proxy)
	req, _ := http.NewRequest(http.MethodGet, "http://public.example/", nil)
	u, err := proxy(req)
	assert.NoError(t, err)
	assert.Nil(t, u)
}

func TestGenerateConfigDomainDenylist(t *testing.T) {
	resetConf()
	cfg, err := GenerateConfig(utConf)
	require.NoError(t, err)
	assert.Empty(t, cfg.DomainDenylist)
	assert.False(t, cfg.DisableSearchDomains)

	resetConf()
	utConf.Set(NetDomainDenylist, []string{"internal.example"})
	utConf.Set(NetDisableSearchDomains, true)
	cfg, err = GenerateConfig(utConf)
	require.NoError(t, err)
	assert.Equal(t, []string{"internal.example"}, cfg.DomainDenylist)
	assert.True(t, cfg.DisableSearchDomains)
}

func TestGuardInvalidCIDR(t *testing.T) {
	_, err := NewGuard(context.Background(), &Config{CIDRDenylist: []string{"not-a-cidr"}})
	assert.Regexp(t, "FF00260", err)
}

func TestGuardHostThatCannotBeNormalizedIsBlocked(t *testing.T) {
	g := newTestGuard(t, &Config{DomainDenylist: []string{"internal.example"}})
	assert.Regexp(t, errBlocked, g.CheckHost(context.Background(), "bad_ü.example"))

	_, err := NewGuard(context.Background(), &Config{DomainDenylist: []string{"bad_ü.example"}})
	assert.Regexp(t, errInvalidDomain, err)
}

func TestGuardDialPassesBadAddressToDialer(t *testing.T) {
	var addrs []string
	dial := newTestGuard(t, &Config{DisableSearchDomains: true}).WrapDialContext(recordingDial(&addrs))
	_, _ = dial(context.Background(), "tcp", "no-port")
	assert.Equal(t, []string{"no-port"}, addrs)
}

func TestGuardNilProxyUnchanged(t *testing.T) {
	var g *Guard
	assert.Nil(t, g.WrapProxy(nil))
}
