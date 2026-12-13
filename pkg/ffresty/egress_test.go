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

package ffresty

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/hyperledger-firefly/common/pkg/ffnet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCountingServer counts requests and returns 200. It also acts as a forward proxy.
func newCountingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(svr.Close)
	return svr, &hits
}

func TestDomainDenylistBlocksRequest(t *testing.T) {
	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"internal.example"})
	utConf.Set(HTTPConfigURL, "http://db.internal.example:12345")
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)

	_, err = c.R().Get("/")
	assert.Regexp(t, "FF00263", err)
}

func TestDomainDenylistBlocksRedirect(t *testing.T) {
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://db.internal.example/", http.StatusFound)
	}))
	defer redirector.Close()

	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"internal.example"})
	utConf.Set(HTTPConfigURL, redirector.URL)
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)

	_, err = c.R().Get("/")
	assert.Regexp(t, "FF00263", err)
}

func TestDomainDenylistBlocksThroughConfiguredProxy(t *testing.T) {
	proxy, hits := newCountingServer(t)

	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"internal.example"})
	utConf.Set(HTTPConfigProxyURL, proxy.URL)
	utConf.Set(HTTPConfigURL, "http://db.internal.example")
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)

	_, err = c.R().Get("/")
	assert.Regexp(t, "FF00263", err)
	assert.Zero(t, hits.Load()) // the proxy never sees the request
}

func TestDomainDenylistBlocksThroughEnvironmentProxy(t *testing.T) {
	proxy, hits := newCountingServer(t)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"internal.example"})
	utConf.Set(HTTPConfigURL, "http://db.internal.example")
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)

	_, err = c.R().Get("/")
	assert.Regexp(t, "FF00263", err)
	assert.Zero(t, hits.Load())
}

func TestCIDRDenylistBlocksMetadataIPThroughProxy(t *testing.T) {
	proxy, hits := newCountingServer(t)

	resetConf()
	utConf.SubSection("net").Set(ffnet.NetCIDRDenylist, []string{"169.254.0.0/16"})
	utConf.Set(HTTPConfigProxyURL, proxy.URL)
	utConf.Set(HTTPConfigURL, "http://169.254.169.254")
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)

	_, err = c.R().Get("/latest/meta-data/")
	assert.Regexp(t, "FF00263", err)
	assert.Zero(t, hits.Load())
}

func TestAllowedHostUsesConfiguredProxy(t *testing.T) {
	proxy, hits := newCountingServer(t)

	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"internal.example"})
	utConf.Set(HTTPConfigProxyURL, proxy.URL)
	utConf.Set(HTTPConfigURL, "http://public.example")
	c, err := New(context.Background(), utConf)
	require.NoError(t, err)
	assert.True(t, c.IsProxySet())

	res, err := c.R().Get("/")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode())
	assert.Equal(t, int32(1), hits.Load())
}

func TestDomainDenylistInvalidEntry(t *testing.T) {
	resetConf()
	utConf.SubSection("net").Set(ffnet.NetDomainDenylist, []string{"*"})

	_, err := GenerateConfig(context.Background(), utConf)
	assert.Regexp(t, "FF00262", err)
}
