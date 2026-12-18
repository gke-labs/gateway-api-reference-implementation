// Copyright 2026 Google LLC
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

package state

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// CertificateData holds the serialized DER bytes of a TLS certificate chain and PKCS#8 private key.
type CertificateData struct {
	Certificate [][]byte `json:"certificate"`
	PrivateKey  []byte   `json:"privateKey"`
}

const (
	// LabelManagedBy is the Kubernetes label key indicating the managing controller.
	LabelManagedBy = "app.kubernetes.io/managed-by"

	// ManagedByValue is the label value for resources managed by singlepod provisioning.
	ManagedByValue = "gari-singlepod"

	// LabelAppName is the label key identifying the application component.
	LabelAppName = "app.kubernetes.io/name"

	// AppNameValue is the label value identifying data-plane components.
	AppNameValue = "gari-dataplane"

	// LabelGatewayName is the Gateway API label key for the parent Gateway name.
	LabelGatewayName = "gateway.networking.k8s.io/gateway-name"

	// DataPlaneHTTPPort is the default container port for HTTP traffic.
	DataPlaneHTTPPort = 8080

	// DataPlaneHTTPSPort is the default container port for HTTPS/TLS traffic.
	DataPlaneHTTPSPort = 8443

	// DataPlaneHealthProbePort is the container port for health probes and metrics.
	DataPlaneHealthProbePort = 8999
)

// HTTP01Challenge represents an ACME HTTP-01 challenge to be served by the data plane.
type HTTP01Challenge struct {
	// Hostname is the domain name that the ACME challenge validates.
	Hostname string `json:"hostname"`
	// Token is the challenge token requested in the URL path.
	Token string `json:"token"`
	// KeyAuthorization is the key authorization content returned as the response body.
	KeyAuthorization string `json:"keyAuthorization"`
}

// DataplaneConfig represents the serialized proxy configuration for a single Gateway.
type DataplaneConfig struct {
	Revision                  string                     `json:"revision,omitempty"`
	GatewayName               types.NamespacedName       `json:"gatewayName"`
	Listeners                 []InternalListener         `json:"listeners"`
	Routes                    []InternalRoute            `json:"routes"`
	Certificates              map[string]CertificateData `json:"certificates,omitempty"`     // certID -> CertificateData
	HostCertificates          map[string]string          `json:"hostCertificates,omitempty"` // hostname -> certID
	DefaultCertID             string                     `json:"defaultCertID,omitempty"`
	BackendClientCertID       string                     `json:"backendClientCertID,omitempty"`
	AllowedSourceCIDRs        []string                   `json:"allowedSourceCIDRs,omitempty"`
	ProxyProtocol             string                     `json:"proxyProtocol,omitempty"`
	ProxyProtocolTrustedCIDRs []string                   `json:"proxyProtocolTrustedCIDRs,omitempty"`
	Challenges                []HTTP01Challenge          `json:"challenges,omitempty"`
}

// ComputeRevision computes a deterministic hash of the DataplaneConfig excluding the Revision field.
func (cfg *DataplaneConfig) ComputeRevision() (string, error) {
	clone := *cfg
	clone.Revision = ""
	data, err := json.Marshal(clone)
	if err != nil {
		return "", fmt.Errorf("failed to marshal dataplane config for revision: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// DataPlaneRejection describes a data plane that rejected a configuration revision and the reason why.
type DataPlaneRejection struct {
	// DataPlane is the identifier of the data plane that rejected the configuration.
	DataPlane string
	// Reason describes why the data plane rejected the configuration.
	Reason string
}

// PublishResult reports what data planes did with a configuration revision for a Gateway.
// An all-zero result with no applied, rejected, or unanswered data planes means no data plane
// reports through this publisher (such as when publishing via Secrets).
type PublishResult struct {
	// Applied is the number of data planes that applied the revision.
	Applied int
	// Rejections records which data planes rejected the revision and why.
	Rejections []DataPlaneRejection
	// NotAnswered is the number of known data planes that have not answered.
	NotAnswered int
}

// DataplanePublisher defines the interface for publishing a Gateway's compiled data-plane configuration.
type DataplanePublisher interface {
	// PublishDataplaneConfig sends the config and does not wait for data planes.
	PublishDataplaneConfig(ctx context.Context, gateway *gatewayv1.Gateway, config *DataplaneConfig) error

	// WaitApplied waits until every data plane known for the Gateway has
	// answered for this revision, or until ctx ends, and reports what each did.
	WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error)
}

// MultiDataplanePublisher broadcasts config updates to multiple DataplanePublishers.
type MultiDataplanePublisher []DataplanePublisher

// NewMultiDataplanePublisher creates a DataplanePublisher that broadcasts to all non-nil publishers.
// If one publisher fails during PublishDataplaneConfig, the others still receive the configuration
// and the state records the joined error. WaitApplied invokes WaitApplied on each publisher and
// merges the results: Applied and NotAnswered counts are summed, Rejections are concatenated, and
// errors are joined with errors.Join.
func NewMultiDataplanePublisher(publishers ...DataplanePublisher) DataplanePublisher {
	var nonNilPublishers []DataplanePublisher
	for _, publisher := range publishers {
		if publisher != nil {
			nonNilPublishers = append(nonNilPublishers, publisher)
		}
	}
	if len(nonNilPublishers) == 0 {
		return nil
	}
	if len(nonNilPublishers) == 1 {
		return nonNilPublishers[0]
	}
	return MultiDataplanePublisher(nonNilPublishers)
}

// PublishDataplaneConfig implements DataplanePublisher.
func (multi MultiDataplanePublisher) PublishDataplaneConfig(ctx context.Context, gateway *gatewayv1.Gateway, config *DataplaneConfig) error {
	var errorsList []error
	for _, publisher := range multi {
		if err := publisher.PublishDataplaneConfig(ctx, gateway, config); err != nil {
			errorsList = append(errorsList, err)
		}
	}
	return errors.Join(errorsList...)
}

// WaitApplied implements DataplanePublisher. It invokes WaitApplied on each publisher and
// merges the results: Applied and NotAnswered counts are summed, Rejections are concatenated,
// and errors are joined with errors.Join.
func (multi MultiDataplanePublisher) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	var mergedResult PublishResult
	var errorsList []error
	for _, publisher := range multi {
		result, err := publisher.WaitApplied(ctx, gateway, revision)
		if err != nil {
			errorsList = append(errorsList, err)
		}
		mergedResult.Applied += result.Applied
		mergedResult.Rejections = append(mergedResult.Rejections, result.Rejections...)
		mergedResult.NotAnswered += result.NotAnswered
	}
	return mergedResult, errors.Join(errorsList...)
}

var _ DataplanePublisher = (MultiDataplanePublisher)(nil)

func tlsCertToData(cert *tls.Certificate) (CertificateData, error) {
	if cert == nil {
		return CertificateData{}, nil
	}
	pkBytes, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return CertificateData{}, fmt.Errorf("failed to marshal private key to PKCS#8: %w", err)
	}
	return CertificateData{
		Certificate: cert.Certificate,
		PrivateKey:  pkBytes,
	}, nil
}

func dataToTLSCert(data CertificateData) (*tls.Certificate, error) {
	if len(data.Certificate) == 0 || len(data.PrivateKey) == 0 {
		return nil, nil
	}
	pk, err := x509.ParsePKCS8PrivateKey(data.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS#8 private key: %w", err)
	}
	cert := &tls.Certificate{
		Certificate: data.Certificate,
		PrivateKey:  pk,
	}
	if len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("failed to parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}
	return cert, nil
}

// BuildDataplaneConfig constructs a DataplaneConfig from listeners, routes, certificates, default certificate, and backend client certificate.
func BuildDataplaneConfig(
	gwKey types.NamespacedName,
	listeners []InternalListener,
	routes []InternalRoute,
	certsMap map[string]*tls.Certificate,
	defaultCert *tls.Certificate,
	backendClientCert *tls.Certificate,
) (*DataplaneConfig, error) {
	cfg := &DataplaneConfig{
		GatewayName:      gwKey,
		Listeners:        listeners,
		Routes:           routes,
		Certificates:     make(map[string]CertificateData),
		HostCertificates: make(map[string]string),
	}

	certIDMap := make(map[*tls.Certificate]string)
	getCertID := func(c *tls.Certificate) (string, error) {
		if c == nil {
			return "", nil
		}
		if id, ok := certIDMap[c]; ok {
			return id, nil
		}
		data, err := tlsCertToData(c)
		if err != nil {
			return "", err
		}
		var id string
		if len(c.Certificate) > 0 {
			h := sha256.Sum256(c.Certificate[0])
			id = hex.EncodeToString(h[:])
		} else {
			h := sha256.Sum256(data.PrivateKey)
			id = hex.EncodeToString(h[:])
		}
		certIDMap[c] = id
		cfg.Certificates[id] = data
		return id, nil
	}

	if defaultCert != nil {
		id, err := getCertID(defaultCert)
		if err != nil {
			return nil, err
		}
		cfg.DefaultCertID = id
	}

	if backendClientCert != nil {
		id, err := getCertID(backendClientCert)
		if err != nil {
			return nil, err
		}
		cfg.BackendClientCertID = id
	}

	if cfg.BackendClientCertID != "" {
		cfg.Routes = wireRoutesBackendClientCertID(routes, cfg.BackendClientCertID)
	}

	if len(listeners) > 0 {
		clonedListeners := make([]InternalListener, len(listeners))
		copy(clonedListeners, listeners)
		for i := range clonedListeners {
			if cfg.BackendClientCertID != "" {
				clonedListeners[i].Routes = wireRoutesBackendClientCertID(clonedListeners[i].Routes, cfg.BackendClientCertID)
			}
			if len(clonedListeners[i].Certificates) > 0 {
				certIDs := make([]string, 0, len(clonedListeners[i].Certificates))
				for _, cert := range clonedListeners[i].Certificates {
					if cert == nil {
						continue
					}
					id, err := getCertID(cert)
					if err != nil {
						return nil, err
					}
					certIDs = append(certIDs, id)
				}
				clonedListeners[i].CertificateIDs = certIDs
			}
		}
		cfg.Listeners = clonedListeners
	}

	var hosts []string
	for host := range certsMap {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)

	for _, host := range hosts {
		cert := certsMap[host]
		if cert != nil {
			id, err := getCertID(cert)
			if err != nil {
				return nil, err
			}
			cfg.HostCertificates[host] = id
		}
	}

	return cfg, nil
}

// ExtractCertificates reconstructs the certificates map and default certificate from DataplaneConfig.
// ExtractParsedCertificates parses all certificates in DataplaneConfig once, keyed by certID.
func (cfg *DataplaneConfig) ExtractParsedCertificates() (map[string]*tls.Certificate, error) {
	if cfg == nil {
		return nil, nil
	}

	parsedCerts := make(map[string]*tls.Certificate, len(cfg.Certificates))
	for id, data := range cfg.Certificates {
		tlsCert, err := dataToTLSCert(data)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate %s: %w", id, err)
		}
		parsedCerts[id] = tlsCert
	}
	return parsedCerts, nil
}

// ExtractCertificates reconstructs TLS certificates from DataplaneConfig.
func (cfg *DataplaneConfig) ExtractCertificates() (map[string]*tls.Certificate, *tls.Certificate, error) {
	parsedCerts, err := cfg.ExtractParsedCertificates()
	if err != nil {
		return nil, nil, err
	}

	certsMap := make(map[string]*tls.Certificate)
	for host, id := range cfg.HostCertificates {
		if cert, ok := parsedCerts[id]; ok {
			certsMap[host] = cert
		}
	}

	var defaultCert *tls.Certificate
	if cfg.DefaultCertID != "" {
		defaultCert = parsedCerts[cfg.DefaultCertID]
	}

	return certsMap, defaultCert, nil
}

// ExtractBackendClientCertificate reconstructs the backend client certificate from DataplaneConfig.
func (cfg *DataplaneConfig) ExtractBackendClientCertificate() (*tls.Certificate, error) {
	if cfg == nil || cfg.BackendClientCertID == "" {
		return nil, nil
	}
	data, ok := cfg.Certificates[cfg.BackendClientCertID]
	if !ok {
		return nil, fmt.Errorf("backend client certificate %s not found in certificates map", cfg.BackendClientCertID)
	}
	return dataToTLSCert(data)
}

// BuildGatewayDataplaneConfig builds a DataplaneConfig for a single compiled Gateway.
func BuildGatewayDataplaneConfig(cg *CompiledGateway) (*DataplaneConfig, error) {
	if cg == nil || cg.Gateway == nil {
		return nil, nil
	}
	gwKey := types.NamespacedName{Namespace: cg.Gateway.Namespace, Name: cg.Gateway.Name}
	listeners, routes := BuildProxyConfig([]*CompiledGateway{cg})
	certsMap, defaultCert := ExtractCertificates([]*CompiledGateway{cg})
	backendClientCert := cg.BackendClientCert

	cfg, err := BuildDataplaneConfig(gwKey, listeners, routes, certsMap, defaultCert, backendClientCert)
	if err != nil {
		return nil, err
	}
	if cg.Parameters != nil {
		cfg.AllowedSourceCIDRs = cg.Parameters.AllowedSourceCIDRs
		cfg.ProxyProtocol = cg.Parameters.ProxyProtocol
		cfg.ProxyProtocolTrustedCIDRs = cg.Parameters.ProxyProtocolTrustedCIDRs
	}

	var challenges []HTTP01Challenge
	seen := make(map[string]bool)
	for _, effectiveListener := range cg.EffectiveListeners {
		for _, challenge := range effectiveListener.ListenerInfo.Challenges {
			key := challenge.Hostname + "/" + challenge.Token
			if !seen[key] {
				seen[key] = true
				challenges = append(challenges, challenge)
			}
		}
	}
	sort.Slice(challenges, func(i, j int) bool {
		if challenges[i].Hostname != challenges[j].Hostname {
			return challenges[i].Hostname < challenges[j].Hostname
		}
		return challenges[i].Token < challenges[j].Token
	})
	cfg.Challenges = challenges

	rev, err := cfg.ComputeRevision()
	if err != nil {
		return nil, err
	}
	cfg.Revision = rev
	return cfg, nil
}

// Marshal serializes DataplaneConfig to JSON.
func (cfg *DataplaneConfig) Marshal() ([]byte, error) {
	return json.Marshal(cfg)
}

// UnmarshalDataplaneConfig deserializes DataplaneConfig from JSON.
func UnmarshalDataplaneConfig(data []byte) (*DataplaneConfig, error) {
	var cfg DataplaneConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ProxyConfigUpdater defines the interface needed to apply configuration, certificates,
// and ACME HTTP-01 challenges to a proxy.
type ProxyConfigUpdater interface {
	UpdateConfig(listeners []InternalListener, routes []InternalRoute) error
	UpdateCertificates(certs map[string]*tls.Certificate, defaultCert *tls.Certificate)
	UpdateChallenges(challenges []HTTP01Challenge)
}

// ApplyDataplaneConfig deserializes JSON-encoded DataplaneConfig, extracts certificates,
// and applies the configuration and certificates to the proxy updater.
func ApplyDataplaneConfig(updater ProxyConfigUpdater, data []byte) error {
	if updater == nil {
		return nil
	}
	cfg, err := UnmarshalDataplaneConfig(data)
	if err != nil {
		return fmt.Errorf("failed to unmarshal dataplane config: %w", err)
	}

	parsedCerts, err := cfg.ExtractParsedCertificates()
	if err != nil {
		return fmt.Errorf("failed to extract certificates: %w", err)
	}

	certsMap := make(map[string]*tls.Certificate)
	for host, id := range cfg.HostCertificates {
		if cert, ok := parsedCerts[id]; ok {
			certsMap[host] = cert
		}
	}
	var defaultCert *tls.Certificate
	if cfg.DefaultCertID != "" {
		defaultCert = parsedCerts[cfg.DefaultCertID]
	}

	resolveTLSClientCert := func(kind, host string, port int32, tlsConfig *InternalTLSConfig) error {
		if tlsConfig != nil && tlsConfig.ClientCertID != "" {
			cert, ok := parsedCerts[tlsConfig.ClientCertID]
			if !ok {
				klog.Errorf("gateway %s: %s %s:%d specifies ClientCertID %q which is missing from certificates",
					cfg.GatewayName, kind, host, port, tlsConfig.ClientCertID)
				return fmt.Errorf("gateway %s: %s %s:%d specifies ClientCertID %q which is missing from certificates",
					cfg.GatewayName, kind, host, port, tlsConfig.ClientCertID)
			}
			tlsConfig.ClientCert = cert
		}
		return nil
	}

	resolveRulesClientCerts := func(rules []InternalRule) error {
		for j := range rules {
			for k := range rules[j].Backends {
				backend := &rules[j].Backends[k]
				if err := resolveTLSClientCert("backend", backend.Host, backend.Port, backend.TLSConfig); err != nil {
					return err
				}
			}
			for k := range rules[j].Mirrors {
				backend := &rules[j].Mirrors[k].Backend
				if err := resolveTLSClientCert("backend", backend.Host, backend.Port, backend.TLSConfig); err != nil {
					return err
				}
			}
			for k := range rules[j].ExtensionRefs {
				extensionRef := &rules[j].ExtensionRefs[k]
				if err := resolveTLSClientCert("extensionRef", extensionRef.Host, extensionRef.Port, extensionRef.TLSConfig); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for i := range cfg.Routes {
		if err := resolveRulesClientCerts(cfg.Routes[i].Rules); err != nil {
			return err
		}
	}

	for i := range cfg.Listeners {
		if len(cfg.Listeners[i].CertificateIDs) > 0 {
			certs := make([]*tls.Certificate, 0, len(cfg.Listeners[i].CertificateIDs))
			for _, certID := range cfg.Listeners[i].CertificateIDs {
				cert, ok := parsedCerts[certID]
				if !ok {
					klog.Errorf("gateway %s: listener %s specifies CertificateID %q which is missing from certificates",
						cfg.GatewayName, cfg.Listeners[i].Name, certID)
					return fmt.Errorf("gateway %s: listener %s specifies CertificateID %q which is missing from certificates",
						cfg.GatewayName, cfg.Listeners[i].Name, certID)
				}
				certs = append(certs, cert)
			}
			cfg.Listeners[i].Certificates = certs
		}
		for j := range cfg.Listeners[i].Routes {
			if err := resolveRulesClientCerts(cfg.Listeners[i].Routes[j].Rules); err != nil {
				return err
			}
		}
	}

	updater.UpdateCertificates(certsMap, defaultCert)
	updater.UpdateChallenges(cfg.Challenges)
	return updater.UpdateConfig(cfg.Listeners, cfg.Routes)
}

func wireRoutesBackendClientCertID(routes []InternalRoute, clientCertID string) []InternalRoute {
	if len(routes) == 0 || clientCertID == "" {
		return routes
	}
	clonedRoutes := make([]InternalRoute, len(routes))
	copy(clonedRoutes, routes)
	for i := range clonedRoutes {
		if len(clonedRoutes[i].Rules) == 0 {
			continue
		}
		clonedRules := make([]InternalRule, len(clonedRoutes[i].Rules))
		copy(clonedRules, clonedRoutes[i].Rules)
		for j := range clonedRules {
			if len(clonedRules[j].Backends) > 0 {
				clonedBackends := make([]InternalBackend, len(clonedRules[j].Backends))
				copy(clonedBackends, clonedRules[j].Backends)
				for k := range clonedBackends {
					if clonedBackends[k].TLSConfig != nil {
						tlsCopy := *clonedBackends[k].TLSConfig
						tlsCopy.ClientCertID = clientCertID
						clonedBackends[k].TLSConfig = &tlsCopy
					}
				}
				clonedRules[j].Backends = clonedBackends
			}
			if len(clonedRules[j].ExtensionRefs) > 0 {
				clonedExtensionRefs := make([]InternalExtensionRef, len(clonedRules[j].ExtensionRefs))
				copy(clonedExtensionRefs, clonedRules[j].ExtensionRefs)
				for k := range clonedExtensionRefs {
					if clonedExtensionRefs[k].TLSConfig != nil {
						tlsCopy := *clonedExtensionRefs[k].TLSConfig
						tlsCopy.ClientCertID = clientCertID
						clonedExtensionRefs[k].TLSConfig = &tlsCopy
					}
				}
				clonedRules[j].ExtensionRefs = clonedExtensionRefs
			}
		}
		clonedRoutes[i].Rules = clonedRules
	}
	return clonedRoutes
}

type inProcessStatus struct {
	// revision is the configuration revision applied to the proxy updater.
	revision string
	// err is the apply error from ApplyDataplaneConfig, or nil if applied successfully.
	err error
}

// InProcessDataplanePublisher is a DataplanePublisher that serializes DataplaneConfig
// to JSON and applies it to an in-process proxy using ApplyDataplaneConfig.
type InProcessDataplanePublisher struct {
	mu       sync.Mutex
	updater  ProxyConfigUpdater
	configs  map[types.NamespacedName]*DataplaneConfig
	statuses map[types.NamespacedName]inProcessStatus
}

// NewInProcessDataplanePublisher creates a new in-process DataplanePublisher for the given proxy updater.
func NewInProcessDataplanePublisher(updater ProxyConfigUpdater) *InProcessDataplanePublisher {
	return &InProcessDataplanePublisher{
		updater:  updater,
		configs:  make(map[types.NamespacedName]*DataplaneConfig),
		statuses: make(map[types.NamespacedName]inProcessStatus),
	}
}

// PublishDataplaneConfig records the config for a Gateway and applies the merged
// configuration to the proxy.
func (p *InProcessDataplanePublisher) PublishDataplaneConfig(ctx context.Context, gw *gatewayv1.Gateway, config *DataplaneConfig) error {
	if p == nil || p.updater == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if gw == nil || config == nil {
		if gw != nil {
			delete(p.configs, types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name})
			delete(p.statuses, types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name})
		} else {
			p.configs = make(map[types.NamespacedName]*DataplaneConfig)
			p.statuses = make(map[types.NamespacedName]inProcessStatus)
		}
		return p.applyLocked()
	}

	gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
	if p.configs == nil {
		p.configs = make(map[types.NamespacedName]*DataplaneConfig)
	}
	if p.statuses == nil {
		p.statuses = make(map[types.NamespacedName]inProcessStatus)
	}
	p.configs[gwKey] = config

	applyErr := p.applyLocked()
	p.statuses[gwKey] = inProcessStatus{
		revision: config.Revision,
		err:      applyErr,
	}

	return nil
}

// WaitApplied waits until every data plane known for the Gateway has answered
// for this revision, or until ctx ends. For the in-process publisher, applying
// happens synchronously in PublishDataplaneConfig, so WaitApplied answers immediately:
// one data plane, applied or rejected with the apply error. If the recorded
// revision differs from the one requested (or no revision was recorded for this Gateway),
// the data plane has not answered for that revision.
func (p *InProcessDataplanePublisher) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	if p == nil {
		return PublishResult{}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	var gwKey types.NamespacedName
	if gateway != nil {
		gwKey = types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}
	}

	status, ok := p.statuses[gwKey]
	if !ok || status.revision != revision {
		return PublishResult{
			NotAnswered: 1,
		}, nil
	}

	if status.err != nil {
		return PublishResult{
			Rejections: []DataPlaneRejection{
				{
					DataPlane: "in-process",
					Reason:    status.err.Error(),
				},
			},
		}, nil
	}

	return PublishResult{
		Applied: 1,
	}, nil
}

func (p *InProcessDataplanePublisher) applyLocked() error {
	if len(p.configs) == 0 {
		emptyData, err := (&DataplaneConfig{}).Marshal()
		if err != nil {
			return err
		}
		return ApplyDataplaneConfig(p.updater, emptyData)
	}

	if len(p.configs) == 1 {
		var singleCfg *DataplaneConfig
		for _, cfg := range p.configs {
			singleCfg = cfg
		}
		data, err := singleCfg.Marshal()
		if err != nil {
			return fmt.Errorf("failed to marshal dataplane config: %w", err)
		}
		return ApplyDataplaneConfig(p.updater, data)
	}

	// Sort Gateway keys for deterministic merging.
	keys := make([]types.NamespacedName, 0, len(p.configs))
	for k := range p.configs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Namespace != keys[j].Namespace {
			return keys[i].Namespace < keys[j].Namespace
		}
		return keys[i].Name < keys[j].Name
	})

	combined := &DataplaneConfig{
		Certificates:     make(map[string]CertificateData),
		HostCertificates: make(map[string]string),
	}
	for _, k := range keys {
		cfg := p.configs[k]
		combined.Listeners = append(combined.Listeners, cfg.Listeners...)
		combined.Routes = append(combined.Routes, cfg.Routes...)
		for certID, certData := range cfg.Certificates {
			combined.Certificates[certID] = certData
		}
		for host, certID := range cfg.HostCertificates {
			combined.HostCertificates[host] = certID
		}
		if combined.DefaultCertID == "" {
			combined.DefaultCertID = cfg.DefaultCertID
		}
		combined.Challenges = append(combined.Challenges, cfg.Challenges...)
	}
	data, err := combined.Marshal()
	if err != nil {
		return fmt.Errorf("failed to marshal combined dataplane config: %w", err)
	}
	return ApplyDataplaneConfig(p.updater, data)
}

var _ DataplanePublisher = (*InProcessDataplanePublisher)(nil)
