/*
Copyright SecureKey Technologies Inc. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package verifiable

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

func TestDownloadCustomSchema(t *testing.T) {
	t.Parallel()

	httpClient := &http.Client{}

	noCacheOpts := &credentialOpts{schemaLoader: newDefaultSchemaLoader()}
	withCacheOpts := &credentialOpts{schemaLoader: &CredentialSchemaLoader{
		schemaDownloadClient: httpClient,
		jsonLoader:           gojsonschema.NewStringLoader(JSONSchemaLoaderV1()),
		cache:                NewExpirableSchemaCache(32*1024*1024, time.Hour),
	}}

	t.Run("HTTP GET request to download custom credentialSchema successes", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
			res.WriteHeader(http.StatusOK)
			_, err := res.Write([]byte("custom schema"))
			require.NoError(t, err)
		}))

		defer func() { testServer.Close() }()

		customSchema, err := getJSONSchema(testServer.URL, noCacheOpts)
		require.NoError(t, err)
		require.Equal(t, []byte("custom schema"), customSchema)
	})

	t.Run("Check custom schema caching", func(t *testing.T) {
		loadsCount := 0
		testServer := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
			res.WriteHeader(http.StatusOK)
			_, err := res.Write([]byte("custom schema"))
			require.NoError(t, err)
			loadsCount++
		}))

		defer func() { testServer.Close() }()

		customSchema, err := getJSONSchema(testServer.URL, withCacheOpts)
		require.NoError(t, err)
		require.Equal(t, []byte("custom schema"), customSchema)

		// Check that schema was downloaded only once - i.e. the cache was used second time
		customSchema2, err := getJSONSchema(testServer.URL, withCacheOpts)
		require.NoError(t, err)
		require.Equal(t, []byte("custom schema"), customSchema2)
		require.Equal(t, 1, loadsCount)

		// Check for cache expiration.
		withCacheOpts = &credentialOpts{schemaLoader: &CredentialSchemaLoader{
			schemaDownloadClient: httpClient,
			jsonLoader:           gojsonschema.NewStringLoader(JSONSchemaLoaderV1()),
			cache:                NewExpirableSchemaCache(32*1024*1024, time.Second),
		}}
		loadsCount = 0
		customSchema4, err := getJSONSchema(testServer.URL, withCacheOpts)
		require.NoError(t, err)
		require.Equal(t, []byte("custom schema"), customSchema4)

		time.Sleep(2 * time.Second)
		customSchema5, err := getJSONSchema(testServer.URL, withCacheOpts)
		require.NoError(t, err)
		require.Equal(t, []byte("custom schema"), customSchema5)
		require.Equal(t, 2, loadsCount)
	})

	t.Run("HTTP GET request to download custom credentialSchema fails", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
			res.WriteHeader(http.StatusSeeOther)
		}))

		defer func() { testServer.Close() }()

		customSchema, err := getJSONSchema(testServer.URL, noCacheOpts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "credential schema endpoint HTTP failure")
		require.Nil(t, customSchema)
	})

	t.Run("HTTP GET request to download custom credentialSchema returns not OK", func(t *testing.T) {
		// HTTP GET failed
		testServer := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
			res.WriteHeader(http.StatusNotFound)
		}))

		defer func() { testServer.Close() }()

		customSchema, err := getJSONSchema(testServer.URL, withCacheOpts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "credential schema endpoint HTTP failure")
		require.Nil(t, customSchema)
	})
}

type roundTripperFunc func(req *http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestDownloadCustomSchema_Concurrent(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const (
			loads     = 5
			schemaURL = "https://issuer.example/schema.json"
			schema    = `{"type": "object"}`
		)

		var downloads atomic.Int32

		release := make(chan struct{})
		client := &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			downloads.Add(1)
			<-release
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(schema)),
			}, nil
		})}
		opts := &credentialOpts{schemaLoader: NewCredentialSchemaLoaderBuilder().
			SetSchemaDownloadClient(client).
			Build()}

		var wg sync.WaitGroup

		got := make([][]byte, loads)
		errs := make([]error, loads)

		for i := range loads {
			wg.Go(func() { got[i], errs[i] = getJSONSchema(schemaURL, opts) })
		}

		// every load is now either downloading or waiting for the download
		synctest.Wait()
		require.Equal(t, int32(1), downloads.Load())
		close(release)
		wg.Wait()

		for i := range loads {
			require.NoError(t, errs[i])
			require.JSONEq(t, schema, string(got[i]))
		}
	})
}
