/*
Copyright SecureKey Technologies Inc. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package verifiable

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/xeipuuv/gojsonreference"
	"github.com/xeipuuv/gojsonschema"
	"golang.org/x/sync/singleflight"
)

// CredentialSchemaLoader defines expirable cache.
type CredentialSchemaLoader struct {
	schemaDownloadClient *http.Client
	cache                SchemaCache
	jsonLoader           gojsonschema.JSONLoader
	downloads            singleflight.Group
}

// CredentialSchemaLoaderBuilder defines a builder of CredentialSchemaLoader.
type CredentialSchemaLoaderBuilder struct {
	loader *CredentialSchemaLoader
}

// NewCredentialSchemaLoaderBuilder creates a new instance of CredentialSchemaLoaderBuilder.
func NewCredentialSchemaLoaderBuilder() *CredentialSchemaLoaderBuilder {
	return &CredentialSchemaLoaderBuilder{
		loader: &CredentialSchemaLoader{},
	}
}

// SetSchemaDownloadClient sets HTTP client to be used to download the schema.
func (b *CredentialSchemaLoaderBuilder) SetSchemaDownloadClient(client *http.Client) *CredentialSchemaLoaderBuilder {
	b.loader.schemaDownloadClient = client
	return b
}

// SetCache defines SchemaCache.
func (b *CredentialSchemaLoaderBuilder) SetCache(cache SchemaCache) *CredentialSchemaLoaderBuilder {
	b.loader.cache = cache
	return b
}

// SetJSONLoader defines gojsonschema.JSONLoader.
func (b *CredentialSchemaLoaderBuilder) SetJSONLoader(loader gojsonschema.JSONLoader) *CredentialSchemaLoaderBuilder {
	b.loader.jsonLoader = loader
	return b
}

// Build constructed CredentialSchemaLoader.
// It creates default HTTP client and JSON schema loader if not defined.
func (b *CredentialSchemaLoaderBuilder) Build() *CredentialSchemaLoader {
	l := b.loader

	if l.schemaDownloadClient == nil {
		l.schemaDownloadClient = &http.Client{}
	}

	if l.jsonLoader == nil {
		l.jsonLoader = schemaLoaderV1()
	}

	return l
}

func newDefaultSchemaLoader() *CredentialSchemaLoader {
	return &CredentialSchemaLoader{
		schemaDownloadClient: &http.Client{},
		jsonLoader:           schemaLoaderV1(),
	}
}

type schemaOpts struct {
	disabledChecks []string
}

// SchemaOpt is create default schema options.
type SchemaOpt func(*schemaOpts)

// WithDisableRequiredField disabled check of required field in default schema.
func WithDisableRequiredField(fieldName string) SchemaOpt {
	return func(opts *schemaOpts) {
		opts.disabledChecks = append(opts.disabledChecks, fieldName)
	}
}

// JSONSchemaLoaderV1 creates default schema with the option to disable the check of specific properties.
func JSONSchemaLoaderV1(opts ...SchemaOpt) string {
	return jsonSchemaLoader(SchemaTemplateV1, []string{
		schemaPropertyType,
		schemaPropertyCredentialSubject,
		schemaPropertyIssuer,
		schemaPropertyIssuanceDate,
	}, opts...)
}

// JSONSchemaLoaderV2 creates default schema with the option to disable the check of specific properties.
func JSONSchemaLoaderV2(opts ...SchemaOpt) string {
	return jsonSchemaLoader(SchemaTemplateV2, []string{
		schemaPropertyType,
		schemaPropertyCredentialSubject,
		schemaPropertyIssuer,
	}, opts...)
}

func jsonSchemaLoader(schemaTemplate string, defaultRequired []string, opts ...SchemaOpt) string {
	dsOpts := &schemaOpts{}
	for _, opt := range opts {
		opt(dsOpts)
	}

	required := ""

	for _, prop := range defaultRequired {
		filterOut := false

		for _, d := range dsOpts.disabledChecks {
			if prop == d {
				filterOut = true
				break
			}
		}

		if !filterOut {
			required += fmt.Sprintf(",%q", prop)
		}
	}

	return fmt.Sprintf(schemaTemplate, required)
}

func schemaLoaderV1() gojsonschema.JSONLoader {
	return gojsonschema.NewStringLoader(JSONSchemaLoaderV1())
}

func schemaLoaderV2() gojsonschema.JSONLoader {
	return gojsonschema.NewStringLoader(JSONSchemaLoaderV2())
}

func getJSONSchema(url string, opts *credentialOpts) ([]byte, error) {
	loader := opts.schemaLoader
	cache := loader.cache

	if cache != nil {
		if cachedBytes, ok := cache.Get(url); ok {
			return cachedBytes, nil
		}
	}

	// TODO pass ctx as paramm
	ctx := opts.schemaDownloadCtx
	if ctx == nil {
		ctx = context.TODO()
	}

	// the download is shared, so one caller giving up must not fail the others
	downloadCtx := context.WithoutCancel(ctx)

	ch := loader.downloads.DoChan(url, func() (interface{}, error) {
		// a download that completed after the cache lookup above is reused
		if cache != nil {
			if cachedBytes, ok := cache.Get(url); ok {
				return cachedBytes, nil
			}
		}

		schemaBytes, err := loadJSONSchema(downloadCtx, url, loader.schemaDownloadClient)
		if err != nil {
			return nil, err
		}

		if cache != nil {
			cache.Put(url, schemaBytes)
		}

		return schemaBytes, nil
	})

	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("load credential schema: %w", context.Cause(ctx))
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil //nolint:forcetypeassert,errcheck
	}
}

func loadJSONSchema(ctx context.Context, url string, client *http.Client) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("load credential schema: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("load credential schema: %w", err)
	}

	defer func() {
		e := resp.Body.Close()
		if e != nil {
			errLogger.Printf("closing response body failed [%v]", e)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("credential schema endpoint HTTP failure [%v]", resp.StatusCode)
	}

	var gotBody []byte

	gotBody, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("credential schema: read response body: %w", err)
	}

	return gotBody, nil
}

// downloadedSchemaLoader is a downloaded credential schema whose remote references are downloaded like the schema
// itself. gojsonschema would otherwise fetch them with http.Get and read file references from the local file system.
type downloadedSchemaLoader struct {
	gojsonschema.JSONLoader
	factory schemaRefLoaderFactory
}

func (l downloadedSchemaLoader) LoaderFactory() gojsonschema.JSONLoaderFactory {
	return l.factory
}

type schemaRefLoaderFactory struct {
	opts *credentialOpts
}

func (f schemaRefLoaderFactory) New(source string) gojsonschema.JSONLoader {
	return &schemaRefLoader{source: source, opts: f.opts}
}

type schemaRefLoader struct {
	source string
	opts   *credentialOpts
}

func (l *schemaRefLoader) JsonSource() interface{} { //nolint:revive,stylecheck // gojsonschema interface
	return l.source
}

func (l *schemaRefLoader) JsonReference() (gojsonreference.JsonReference, error) { //nolint:revive,stylecheck
	return gojsonreference.NewJsonReference(l.source)
}

func (l *schemaRefLoader) LoaderFactory() gojsonschema.JSONLoaderFactory {
	return schemaRefLoaderFactory{opts: l.opts}
}

// LoadJSON loads the whole document of the reference; gojsonschema resolves the fragment.
func (l *schemaRefLoader) LoadJSON() (interface{}, error) {
	ref, err := url.Parse(l.source)
	if err != nil {
		return nil, fmt.Errorf("credential schema reference %q: %w", l.source, err)
	}

	ref.Fragment = ""
	ref.RawFragment = ""
	docURL := ref.String()

	// gojsonschema embeds these and never downloads them, which keeps them working offline
	if _, ok := jsonSchemaMetaSchemas[docURL]; ok {
		return gojsonschema.NewReferenceLoader(docURL).LoadJSON()
	}

	schemaData, err := getJSONSchema(docURL, l.opts)
	if err != nil {
		return nil, fmt.Errorf("load of credential schema reference %s: %w", docURL, err)
	}

	return gojsonschema.NewBytesLoader(schemaData).LoadJSON()
}

//nolint:gochecknoglobals
var jsonSchemaMetaSchemas = map[string]struct{}{
	"http://json-schema.org/draft-04/schema": {},
	"http://json-schema.org/draft-06/schema": {},
	"http://json-schema.org/draft-07/schema": {},
}
