/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package jwt_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trustbloc/kms-go/doc/jose"

	"github.com/trustbloc/vc-go/proof/testsupport"

	. "github.com/trustbloc/vc-go/jwt"
)

type CustomClaim struct {
	*Claims

	PrivateClaim1 string `json:"privateClaim1,omitempty"`
}

const (
	// signatureEdDSA defines EdDSA alg.
	signatureEdDSA = "EdDSA"

	// signatureRS256 defines RS256 alg.
	signatureRS256 = "RS256"

	signKeyController = "did:test:example"
	signKeyID         = "did:test:example#key1"
)

func TestNewSigned(t *testing.T) {
	claims := createClaims()

	t.Run("Create JWS signed by EdDSA", func(t *testing.T) {
		r := require.New(t)

		pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
		r.NoError(err)

		proofCreator, proofChecker := testsupport.NewEd25519Pair(pubKey, privKey, signKeyID)

		token, err := NewSigned(claims, SignParameters{
			KeyID:  signKeyID,
			JWTAlg: signatureEdDSA,
		}, proofCreator)

		r.NoError(err)
		jws, err := token.Serialize(false)
		require.NoError(t, err)

		var parsedClaims CustomClaim
		err = verifyEd25519ViaGoJose(jws, pubKey, &parsedClaims)
		r.NoError(err)
		r.Equal(*claims, parsedClaims)

		_, _, err = ParseAndCheckProof(jws, proofChecker, true)
		r.NoError(err)
	})

	t.Run("Create JWS signed by RS256", func(t *testing.T) {
		r := require.New(t)

		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		r.NoError(err)

		pubKey := &privKey.PublicKey

		proofCreator, proofChecker := testsupport.NewRSA256Pair(privKey, signKeyID)

		token, err := NewSigned(claims, SignParameters{
			KeyID:  signKeyID,
			JWTAlg: signatureRS256,
		}, proofCreator)
		r.NoError(err)
		jws, err := token.Serialize(false)
		require.NoError(t, err)

		var parsedClaims CustomClaim
		err = VerifyRS256ViaGoJose(jws, pubKey, &parsedClaims)
		r.NoError(err)
		r.Equal(*claims, parsedClaims)

		_, _, err = ParseAndCheckProof(jws, proofChecker, true)
		r.NoError(err)
	})
}

func TestNewUnsecured(t *testing.T) {
	claims := createClaims()

	t.Run("Create unsecured JWT", func(t *testing.T) {
		r := require.New(t)

		token, err := NewUnsecured(claims)
		r.NoError(err)
		jwtUnsecured, err := token.Serialize(false)
		r.NoError(err)
		r.NotEmpty(jwtUnsecured)

		parsedJWT, _, err := Parse(jwtUnsecured)
		r.NoError(err)
		r.NotNil(parsedJWT)

		var parsedClaims CustomClaim
		err = parsedJWT.DecodeClaims(&parsedClaims)
		r.NoError(err)
		r.Equal(*claims, parsedClaims)
	})

	t.Run("Invalid claims", func(t *testing.T) {
		token, err := NewUnsecured("not JSON claims")
		require.Error(t, err)
		require.Nil(t, token)
		require.Contains(t, err.Error(), "unmarshallable claims")

		token, err = NewUnsecured(getUnmarshallableMap())
		require.Error(t, err)
		require.Nil(t, token)
		require.Contains(t, err.Error(), "marshal JWT claims")
	})
}

func TestParse(t *testing.T) {
	r := require.New(t)

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	r.NoError(err)

	proofCreator, proofChecker := testsupport.NewEd25519Pair(pubKey, privKey, signKeyID)

	claims := map[string]any{"iss": signKeyController}

	token, err := NewSigned(claims, SignParameters{
		KeyID:  signKeyID,
		JWTAlg: signatureEdDSA}, proofCreator)
	r.NoError(err)

	jws, err := token.Serialize(false)
	r.NoError(err)

	jsonWebToken, _, err := Parse(jws)
	r.NoError(err)

	_, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.NoError(err)

	var parsedClaims map[string]any
	err = jsonWebToken.DecodeClaims(&parsedClaims)
	r.NoError(err)

	r.Equal(claims, parsedClaims)

	var decodedClaims map[string]any

	_, _, err = Parse(jws, DecodeClaimsTo(&decodedClaims))
	r.NoError(err)

	r.Equal(claims, decodedClaims)

	// parse without .Payload data
	jsonWebToken, _, err = ParseAndCheckProof(jws, proofChecker, true,
		WithIgnoreClaimsMapDecoding(true))
	r.NoError(err)
	assert.Nil(t, jsonWebToken.Payload)

	// parse detached JWT
	jwsParts := strings.Split(jws, ".")
	jwsDetached := fmt.Sprintf("%s..%s", jwsParts[0], jwsParts[2])

	jwsPayload, err := base64.RawURLEncoding.DecodeString(jwsParts[1])
	require.NoError(t, err)

	jsonWebToken, _, err = Parse(jwsDetached, WithJWTDetachedPayload(jwsPayload))
	r.NoError(err)
	r.NotNil(r, jsonWebToken)

	_, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.NoError(err)

	// claims is not JSON
	jws, err = buildJWS(proofCreator, map[string]any{"alg": "EdDSA"}, "not JSON")
	r.NoError(err)
	token, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.Error(err)
	r.Contains(err.Error(), "read JWT claims from JWS payload")
	r.Nil(token)

	// invalid issuer
	jws, err = buildJWS(proofCreator,
		map[string]any{"alg": "EdDSA", "typ": "JWT"},
		map[string]any{"iss": "Albert"})
	r.NoError(err)
	_, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.ErrorContains(err, "\"Albert\" not supports \"did:test:example#key1\"")

	// missed issuer
	jws, err = buildJWS(proofCreator,
		map[string]any{"alg": "EdDSA", "typ": "JWT"},
		map[string]any{})
	r.NoError(err)
	_, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.ErrorContains(err, "iss claim is required")

	// type is not JWT
	jws, err = buildJWS(proofCreator,
		map[string]any{"alg": "EdDSA", "typ": "JWM"},
		map[string]any{"iss": "Albert"})
	r.NoError(err)
	token, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.Error(err)
	r.Contains(err.Error(), "typ is not JWT")
	r.Nil(token)

	// content type is not empty (equals to JWT)
	jws, err = buildJWS(proofCreator,
		map[string]any{"alg": "EdDSA", "typ": "JWT", "cty": "JWT"},
		map[string]any{"iss": "Albert"})
	r.NoError(err)
	token, _, err = ParseAndCheckProof(jws, proofChecker, true)
	r.Error(err)
	r.Contains(err.Error(), "nested JWT is not supported")
	r.Nil(token)

	// handle compact JWS of invalid form
	token, _, err = Parse("invalid.compact.JWS")
	r.Error(err)
	r.Contains(err.Error(), "parse JWT from compact JWS")
	r.Nil(token)

	// pass not compact JWS
	token, _, err = Parse("invalid jws")
	r.Error(err)
	r.EqualError(err, "JWT of compacted JWS form is supported only")
	r.Nil(token)
}

func buildJWS(signer ProofCreator, headers jose.Headers, claims any) (string, error) {
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	joseSign, err := NewJOSESigner(SignParameters{
		KeyID:  "did:test:example#key1",
		JWTAlg: signatureEdDSA}, signer)
	if err != nil {
		return "", err
	}

	jws, err := jose.NewJWS(headers, nil, claimsBytes, joseSign)
	if err != nil {
		return "", err
	}

	return jws.SerializeCompact(false)
}

func TestJSONWebToken_DecodeClaims(t *testing.T) {
	token, err := getValidJSONWebToken()
	require.NoError(t, err)

	var tokensMap map[string]any

	err = token.DecodeClaims(&tokensMap)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"iss": "Albert"}, tokensMap)

	var claims Claims

	err = token.DecodeClaims(&claims)
	require.NoError(t, err)
	require.Equal(t, Claims{Issuer: "Albert"}, claims)

	token, err = getJSONWebTokenWithInvalidPayload()
	require.NoError(t, err)

	err = token.DecodeClaims(&claims)
	require.Error(t, err)
}

func TestJSONWebToken_LookupStringHeader(t *testing.T) {
	token, err := getValidJSONWebToken()
	require.NoError(t, err)

	require.Equal(t, "JWT", token.LookupStringHeader("typ"))

	require.Empty(t, token.LookupStringHeader("undef"))

	token.Headers["not_str"] = 55
	require.Empty(t, token.LookupStringHeader("not_str"))
}

func TestJSONWebToken_Serialize(t *testing.T) {
	token, err := getValidJSONWebToken()
	require.NoError(t, err)

	tokenSerialized, err := token.Serialize(false)
	require.NoError(t, err)
	require.NotEmpty(t, tokenSerialized)
}

func Test_IsJWS(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	j, err := json.Marshal(map[string]string{"alg": "none"})
	require.NoError(t, err)

	jb64 := base64.RawURLEncoding.EncodeToString(j)

	type args struct {
		data string
	}

	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "two parts only",
			args: args{"two parts.only"},
			want: false,
		},
		{
			name: "empty third part",
			args: args{"empty third.part."},
			want: false,
		},
		{
			name: "part 1 is not base64 decoded",
			args: args{"not base64.part2.part3"},
			want: false,
		},
		{
			name: "part 1 is not JSON",
			args: args{fmt.Sprintf("%s.part2.part3", b64)},
			want: false,
		},
		{
			name: "part 2 is not base64 decoded",
			args: args{fmt.Sprintf("%s.not base64.part3", jb64)},
			want: false,
		},
		{
			name: "part 2 is not JSON",
			args: args{fmt.Sprintf("%s.%s.part3", jb64, b64)},
			want: false,
		},
		{
			name: "is JWS",
			args: args{fmt.Sprintf("%s.%s.signature", jb64, jb64)},
			want: true,
		},
	}

	for i := range tests {
		tt := tests[i]
		t.Run(tt.name, func(t *testing.T) {
			if got := IsJWS(tt.args.data); got != tt.want {
				t.Errorf("isJWS() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_IsJWTUnsecured(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	j, err := json.Marshal(map[string]string{"alg": "none"})
	require.NoError(t, err)

	jb64 := base64.RawURLEncoding.EncodeToString(j)

	type args struct {
		data string
	}

	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "two parts only",
			args: args{"two parts.only"},
			want: false,
		},
		{
			name: "not empty third part",
			args: args{"third.part.not-empty"},
			want: false,
		},
		{
			name: "part 1 is not base64 decoded",
			args: args{"not base64.part2.part3"},
			want: false,
		},
		{
			name: "part 1 is not JSON",
			args: args{fmt.Sprintf("%s.part2.part3", b64)},
			want: false,
		},
		{
			name: "part 2 is not base64 decoded",
			args: args{fmt.Sprintf("%s.not base64.part3", jb64)},
			want: false,
		},
		{
			name: "part 2 is not JSON",
			args: args{fmt.Sprintf("%s.%s.part3", jb64, b64)},
			want: false,
		},
		{
			name: "is JWT unsecured",
			args: args{fmt.Sprintf("%s.%s.", jb64, jb64)},
			want: true,
		},
	}

	for i := range tests {
		tt := tests[i]
		t.Run(tt.name, func(t *testing.T) {
			if got := IsJWTUnsecured(tt.args.data); got != tt.want {
				t.Errorf("isJWTUnsecured() = %v, want %v", got, tt.want)
			}
		})
	}
}

type testToMapStruct struct {
	TestField string `json:"a"`
}

func Test_toMap(t *testing.T) {
	inputMap := map[string]any{"a": "b"}

	r := require.New(t)

	// pass map
	resultMap, err := PayloadToMap(inputMap)
	r.NoError(err)
	r.Equal(inputMap, resultMap)

	// pass []byte
	inputMapBytes, err := json.Marshal(inputMap)
	r.NoError(err)
	resultMap, err = PayloadToMap(inputMapBytes)
	r.NoError(err)
	r.Equal(inputMap, resultMap)

	// pass string
	inputMapStr := string(inputMapBytes)
	resultMap, err = PayloadToMap(inputMapStr)
	r.NoError(err)
	r.Equal(inputMap, resultMap)

	// pass struct
	s := testToMapStruct{TestField: "b"}
	resultMap, err = PayloadToMap(s)
	r.NoError(err)
	r.Equal(inputMap, resultMap)

	// pass invalid []byte
	resultMap, err = PayloadToMap([]byte("not JSON"))
	r.Error(err)
	r.Contains(err.Error(), "convert to map")
	r.Nil(resultMap)

	// pass invalid structure
	resultMap, err = PayloadToMap(make(chan int))
	r.Error(err)
	r.Contains(err.Error(), "marshal interface[chan int]: json: unsupported type: chan int")
	r.Nil(resultMap)
}

func getValidJSONWebToken() (*JSONWebToken, error) {
	claims := map[string]any{"iss": "Albert"}

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	proofCreator, _ := testsupport.NewEd25519Pair(pubKey, privKey, signKeyID)

	return NewSigned(claims, SignParameters{
		JWTAlg:            signatureEdDSA,
		AdditionalHeaders: map[string]any{"typ": "JWT"},
	}, proofCreator)
}

func getJSONWebTokenWithInvalidPayload() (*JSONWebToken, error) {
	token, err := getValidJSONWebToken()
	if err != nil {
		return nil, err
	}

	// hack the token
	token.Payload = getUnmarshallableMap()

	return token, nil
}

func verifyEd25519ViaGoJose(jws string, pubKey ed25519.PublicKey, claims any) error {
	jwtToken, err := jwt.ParseSigned(jws, []gojose.SignatureAlgorithm{gojose.EdDSA, gojose.RS256})
	if err != nil {
		return fmt.Errorf("parse VC from signed JWS: %w", err)
	}

	if err = jwtToken.Claims(pubKey, claims); err != nil {
		return fmt.Errorf("verify JWT signature: %w", err)
	}

	return nil
}

func VerifyRS256ViaGoJose(jws string, pubKey *rsa.PublicKey, claims any) error {
	jwtToken, err := jwt.ParseSigned(jws, []gojose.SignatureAlgorithm{gojose.EdDSA, gojose.RS256})
	if err != nil {
		return fmt.Errorf("parse VC from signed JWS: %w", err)
	}

	if err = jwtToken.Claims(pubKey, claims); err != nil {
		return fmt.Errorf("verify JWT signature: %w", err)
	}

	return nil
}

func getUnmarshallableMap() map[string]any {
	return map[string]any{"error": map[chan int]any{make(chan int): 6}}
}

func createClaims() *CustomClaim {
	issued := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	expiry := time.Date(2022, time.January, 1, 0, 0, 0, 0, time.UTC)
	notBefore := time.Date(2021, time.January, 1, 0, 0, 0, 0, time.UTC)

	return &CustomClaim{
		Claims: &Claims{
			Issuer:    signKeyController,
			Subject:   "sub",
			Audience:  []string{"aud"},
			Expiry:    jwt.NewNumericDate(expiry),
			NotBefore: jwt.NewNumericDate(notBefore),
			IssuedAt:  jwt.NewNumericDate(issued),
			ID:        "id",
		},

		PrivateClaim1: "private claim",
	}
}

func Test_checkHeaders(t *testing.T) {
	type args struct {
		headers map[string]any
	}

	tests := []struct {
		name    string
		args    args
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name: "OK",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        "JWT",
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "OK Explicit type",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        "openid4vci-proof+jwt",
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "alg missed",
			args: args{
				headers: map[string]any{
					jose.HeaderType:        "JWT",
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.Error,
		},
		{
			name: "invalid typ format",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        123,
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.Error,
		},
		{
			name: "Explicit type - invalid prefix",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        "jose+json",
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.Error,
		},
		{
			name: "invalid typ",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        "jwt",
					jose.HeaderContentType: "application/example;part=\"1/2\"",
				},
			},
			wantErr: assert.Error,
		},
		{
			name: "invalid cty",
			args: args{
				headers: map[string]any{
					jose.HeaderAlgorithm:   "EdDSA",
					jose.HeaderType:        "JWT",
					jose.HeaderContentType: "JWT",
				},
			},
			wantErr: assert.Error,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.wantErr(t, CheckHeaders(tt.args.headers), fmt.Sprintf("CheckHeaders(%v)", tt.args.headers))
		})
	}
}
