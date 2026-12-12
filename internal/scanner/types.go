package scanner

import (
	"time"

	"github.com/krakenkey/probe/internal/config"
)

type ScanResult struct {
	Endpoint    EndpointResult     `json:"endpoint"`
	Connection  ConnectionResult   `json:"connection"`
	Certificate *CertificateResult `json:"certificate,omitempty"`
}

type EndpointResult struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	SNI  string `json:"sni"`
}

type ConnectionResult struct {
	Success     bool    `json:"success"`
	Error       *string `json:"error"`
	LatencyMs   int64   `json:"latencyMs,omitempty"`
	TLSVersion  string  `json:"tlsVersion,omitempty"`
	CipherSuite string  `json:"cipherSuite,omitempty"`
	OCSPStapled bool    `json:"ocspStapled,omitempty"`
	// KeyExchange is the negotiated key exchange group, e.g.
	// "X25519MLKEM768", "X25519" or "P-256". Empty for a TLS 1.2 RSA key
	// exchange and when the connection failed.
	KeyExchange string `json:"keyExchange,omitempty"`
	// PostQuantum is true when KeyExchange is a hybrid post-quantum group.
	// The KrakenKey API works this out from keyExchange itself and ignores
	// this field.
	PostQuantum bool `json:"postQuantum,omitempty"`
}

type CertificateResult struct {
	Subject            string    `json:"subject"`
	SANs               []string  `json:"sans"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serialNumber"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	DaysUntilExpiry    int       `json:"daysUntilExpiry"`
	KeyType            string    `json:"keyType"`
	KeySize            int       `json:"keySize"`
	KeyCurve           string    `json:"keyCurve,omitempty"` // ECDSA only: "P-256", "P-384", "P-521"
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	Fingerprint        string    `json:"fingerprint"`
	ChainDepth         int       `json:"chainDepth"`
	ChainComplete      bool      `json:"chainComplete"`
	Trusted            bool      `json:"trusted"`
}

func EndpointFromConfig(ep config.Endpoint) EndpointResult {
	sni := ep.SNI
	if sni == "" {
		sni = ep.Host
	}
	return EndpointResult{
		Host: ep.Host,
		Port: ep.Port,
		SNI:  sni,
	}
}
