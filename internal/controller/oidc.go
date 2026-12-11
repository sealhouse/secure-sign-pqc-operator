package controller

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"text/template"

	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

// inClusterKey is the in-cluster issuer's key in the configuration file
// when it has no URL; the service replaces it with the cluster's issuer.
const inClusterKey = "in-cluster"

// oidcIssuer is one issuer in the configuration file Fulcio and Rekor read.
type oidcIssuer struct {
	IssuerURL  string `json:"IssuerURL,omitempty"`
	ClientID   string `json:"ClientID"`
	Type       string `json:"Type"`
	CIProvider string `json:"CIProvider,omitempty"`
	CACert     string `json:"CACert,omitempty"`
	InCluster  bool   `json:"InCluster,omitempty"`
}

// builtinCIProviders is Fulcio's CI issuer metadata from our Fulcio fork's
// config/identity/config.yaml, without the deprecated github-workflow-*
// extensions.
//
//go:embed ci_providers.json
var builtinCIProvidersJSON []byte

var builtinCIProviders = func() map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(builtinCIProvidersJSON, &m); err != nil {
		panic(err)
	}
	return m
}()

// fulcioExtensions maps Fulcio's extension names to their fields in its
// JSON configuration.
var fulcioExtensions = map[string]string{
	"build-signer-uri":                        "BuildSignerURI",
	"build-signer-digest":                     "BuildSignerDigest",
	"runner-environment":                      "RunnerEnvironment",
	"source-repository-uri":                   "SourceRepositoryURI",
	"source-repository-digest":                "SourceRepositoryDigest",
	"source-repository-ref":                   "SourceRepositoryRef",
	"source-repository-identifier":            "SourceRepositoryIdentifier",
	"source-repository-owner-uri":             "SourceRepositoryOwnerURI",
	"source-repository-owner-identifier":      "SourceRepositoryOwnerIdentifier",
	"build-config-uri":                        "BuildConfigURI",
	"build-config-digest":                     "BuildConfigDigest",
	"build-trigger":                           "BuildTrigger",
	"run-invocation-uri":                      "RunInvocationURI",
	"source-repository-visibility-at-signing": "SourceRepositoryVisibilityAtSigning",
	"deployment-environment":                  "DeploymentEnvironment",
	"subject":                                 "Subject",
}

// ciIssuerMetadata is one CI provider in the configuration file.
type ciIssuerMetadata struct {
	DefaultTemplateValues          map[string]string `json:"DefaultTemplateValues,omitempty"`
	ExtensionTemplates             map[string]string `json:"ExtensionTemplates"`
	SubjectAlternativeNameTemplate string            `json:"SubjectAlternativeNameTemplate"`
}

// oidcConfig is a service's issuer configuration: the file it reads, and
// whether it reads the cluster's issuer with its service account token.
type oidcConfig struct {
	file      string
	inCluster bool
}

// loadOIDCConfig renders issuers, listed at field, as the configuration
// file, with the CI providers they name from providers or the built-in
// ones. An issuer's caCert must be certificates only, and a provider's
// templates must parse.
func loadOIDCConfig(field string, issuers []pqcv1alpha1.OIDCIssuer, providers []pqcv1alpha1.CIProvider) (oidcConfig, error) {
	byKey := make(map[string]oidcIssuer, len(issuers))
	metadata := map[string]any{}
	c := oidcConfig{}
	for i, iss := range issuers {
		if iss.CACert != "" {
			if err := checkCertificates([]byte(iss.CACert)); err != nil {
				return oidcConfig{}, &blockedError{
					reason: "InvalidOIDCIssuer",
					msg:    fmt.Sprintf("%s[%d].caCert for %s: %v", field, i, iss.IssuerURL, err),
				}
			}
		}
		if iss.CIProvider != "" {
			m, err := ciProvider(iss.CIProvider, providers)
			if err != nil {
				return oidcConfig{}, &blockedError{
					reason: "InvalidOIDCIssuer",
					msg:    fmt.Sprintf("%s[%d].ciProvider for %s: %v", field, i, iss.IssuerURL, err),
				}
			}
			metadata[iss.CIProvider] = m
		}
		key := iss.IssuerURL
		if key == "" {
			key = inClusterKey
		}
		c.inCluster = c.inCluster || iss.InCluster
		byKey[key] = oidcIssuer{IssuerURL: iss.IssuerURL, ClientID: iss.ClientID, Type: string(iss.Type),
			CIProvider: iss.CIProvider, CACert: iss.CACert, InCluster: iss.InCluster}
	}
	file := struct {
		OIDCIssuers      map[string]oidcIssuer `json:"OIDCIssuers"`
		CIIssuerMetadata map[string]any        `json:"CIIssuerMetadata,omitempty"`
	}{byKey, metadata}
	// Map keys marshal sorted, so the same issuers render the same file.
	raw, err := json.Marshal(file)
	c.file = string(raw)
	return c, err
}

// ciProvider is the named CI provider's metadata: the one in providers, or
// the built-in one.
func ciProvider(name string, providers []pqcv1alpha1.CIProvider) (any, error) {
	for _, p := range providers {
		if p.Name != name {
			continue
		}
		m := ciIssuerMetadata{
			DefaultTemplateValues:          p.DefaultTemplateValues,
			ExtensionTemplates:             make(map[string]string, len(p.ExtensionTemplates)),
			SubjectAlternativeNameTemplate: p.SubjectAlternativeNameTemplate,
		}
		if err := checkTemplate(p.SubjectAlternativeNameTemplate); err != nil {
			return nil, fmt.Errorf("ciProviders %s subjectAlternativeNameTemplate: %w", name, err)
		}
		for ext, t := range p.ExtensionTemplates {
			field, ok := fulcioExtensions[ext]
			if !ok {
				return nil, fmt.Errorf("ciProviders %s has no extension %s", name, ext)
			}
			if err := checkTemplate(t); err != nil {
				return nil, fmt.Errorf("ciProviders %s extensionTemplates %s: %w", name, ext, err)
			}
			m.ExtensionTemplates[field] = t
		}
		return m, nil
	}
	if m, ok := builtinCIProviders[name]; ok {
		return m, nil
	}
	return nil, fmt.Errorf("no CI provider %s in ciProviders or built in", name)
}

// checkTemplate parses t as Fulcio does when it loads the file, so a bad
// template blocks the instance rather than stopping the service.
func checkTemplate(t string) error {
	_, err := template.New("").Option("missingkey=error").Parse(t)
	return err
}

// checkCertificates requires a PEM bundle of one or more certificates and
// nothing else.
func checkCertificates(bundle []byte) error {
	rest := bytes.TrimSpace(bundle)
	n := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return errors.New("has data that is not PEM")
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("has a %s block; only certificates are allowed", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("certificate %d: %w", n+1, err)
		}
		n++
		rest = bytes.TrimSpace(rest)
	}
	if n == 0 {
		return errors.New("has no certificate")
	}
	return nil
}

// addToPod gives a pod that reads the cluster's issuer its service account
// token. Other pods keep none.
func (c oidcConfig) addToPod(pod *corev1ac.PodSpecApplyConfiguration) {
	if c.inCluster {
		pod.WithAutomountServiceAccountToken(true)
	}
}
