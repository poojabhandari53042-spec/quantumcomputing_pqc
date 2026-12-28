#!/usr/bin/env bash
set -euo pipefail

mkdir -p pqc-hybrid-tls-demo/{cbom,certs,server,client,proxy,scripts,.devcontainer}
cd pqc-hybrid-tls-demo

# 1. go.mod
cat > go.mod <<'EOF'
module pqc-demo

go 1.24
EOF

# 2. CycloneDX CBOM
cat > cbom/cbom.json <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "cryptographic-asset",
      "name": "identity-vault-tls-edge",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3",
          "cryptoRefArray": ["X25519MLKEM768", "ECDSA-P256"]
        }
      },
      "properties": [
        { "name": "data-retention-years", "value": "15" },
        { "name": "migration-wave", "value": "wave-1-hybrid-kem" },
        { "name": "nist-quantum-security-level-kem", "value": "3" }
      ]
    },
    {
      "type": "cryptographic-asset",
      "name": "internal-signing-ca",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "parameterSetIdentifier": "ECDSA-P256",
          "nistQuantumSecurityLevel": 0
        }
      },
      "properties": [
        { "name": "migration-wave", "value": "wave-2-mldsa-refresh" }
      ]
    }
  ]
}
EOF

# 3. Classical ECDSA P-256 cert (Wave 1 keeps auth classical)
cat > certs/san.cnf <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_req
prompt = no

[req_dn]
CN = localhost

[v3_req]
subjectAltName = DNS:localhost,IP:127.0.0.1
keyUsage = digitalSignature
extendedKeyUsage = serverAuth
EOF

openssl ecparam -name prime256v1 -genkey -noout -out certs/ecdsa-p256.key
openssl req -x509 -new -key certs/ecdsa-p256.key -days 30 \
  -config certs/san.cnf -out certs/ecdsa-p256.crt

# 4. Hybrid TLS 1.3 Server
cat > server/main.go <<'EOF'
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"time"
)

type probeResponse struct {
	Status       string `json:"status"`
	TLSVersion   string `json:"tls_version"`
	CipherSuite  string `json:"cipher_suite"`
	NegotiatedID uint16 `json:"negotiated_curve_id"`
	Negotiated   string `json:"negotiated_group"`
	Wave         string `json:"wave"`
}

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	certFile := flag.String("cert", "certs/ecdsa-p256.crt", "classical cert path")
	keyFile := flag.String("key", "certs/ecdsa-p256.key", "classical key path")
	strict := flag.Bool("strict", false, "enforce X25519MLKEM768 (reject classical-only KEX)")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load cert: %v", err)
	}

	curves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
	}
	if *strict {
		curves = []tls.CurveID{tls.X25519MLKEM768}
	}

	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		cs := r.TLS
		if cs == nil {
			http.Error(w, "no TLS state", http.StatusInternalServerError)
			return
		}
		group := cs.CurveID.String()
		wave := "wave-1-hybrid-kem"
		if cs.CurveID != tls.X25519MLKEM768 {
			wave = "classical-fallback"
		}
		log.Printf("peer=%s group=%s (0x%04X) cipher=%s wave=%s",
			r.RemoteAddr, group, uint16(cs.CurveID), tls.CipherSuiteName(cs.CipherSuite), wave)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(probeResponse{
			Status:       "ok",
			TLSVersion:   tls.VersionName(cs.Version),
			CipherSuite:  tls.CipherSuiteName(cs.CipherSuite),
			NegotiatedID: uint16(cs.CurveID),
			Negotiated:   group,
			Wave:         wave,
		})
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("listening on %s (strict=%v, codepoint=0x%04X)", *addr, *strict, uint16(tls.X25519MLKEM768))
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
EOF

# 5. Probe Client
cat > client/main.go <<'EOF'
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"
)

type probeResult struct {
	Mode       string        `json:"mode"`
	OK         bool          `json:"ok"`
	Latency    time.Duration `json:"latency_ms"`
	CurveID    uint16        `json:"curve_id"`
	CurveName  string        `json:"curve_name"`
	ServerWave string        `json:"server_wave,omitempty"`
	Error      string        `json:"error,omitempty"`
}

func runProbe(target, caPath, mode string, curves []tls.CurveID) probeResult {
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return probeResult{Mode: mode, Error: fmt.Sprintf("read CA: %v", err)}
	}
	pool.AppendCertsFromPEM(pem)

	tlsCfg := &tls.Config{
		RootCAs:          pool,
		ServerName:       "localhost",
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}

	transport := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}

	start := time.Now()
	conn, err := tls.Dial("tcp", target, tlsCfg)
	if err != nil {
		return probeResult{
			Mode:    mode,
			Latency: time.Since(start) / time.Millisecond,
			Error:   err.Error(),
		}
	}
	negotiated := conn.ConnectionState().CurveID
	_ = conn.Close()

	resp, err := client.Get("https://" + target + "/healthz")
	elapsed := time.Since(start) / time.Millisecond
	if err != nil {
		return probeResult{
			Mode:      mode,
			Latency:   elapsed,
			CurveID:   uint16(negotiated),
			CurveName: negotiated.String(),
			Error:     err.Error(),
		}
	}
	defer resp.Body.Close()

	var body struct {
		Wave string `json:"wave"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)

	return probeResult{
		Mode:       mode,
		OK:         resp.StatusCode == http.StatusOK,
		Latency:    elapsed,
		CurveID:    uint16(negotiated),
		CurveName:  negotiated.String(),
		ServerWave: body.Wave,
	}
}

func main() {
	target := flag.String("target", "127.0.0.1:8443", "host:port")
	ca := flag.String("ca", "certs/ecdsa-p256.crt", "CA/cert PEM path")
	iters := flag.Int("n", 5, "iterations per mode")
	flag.Parse()

	modes := []struct {
		name   string
		curves []tls.CurveID
	}{
		{"hybrid-mlkem768", []tls.CurveID{tls.X25519MLKEM768}},
		{"classical-x25519", []tls.CurveID{tls.X25519}},
	}

	for _, m := range modes {
		var total time.Duration
		var okCount int
		var lastCurve string
		var lastID uint16
		var lastErr string

		for i := 0; i < *iters; i++ {
			r := runProbe(*target, *ca, m.name, m.curves)
			total += r.Latency
			lastCurve = r.CurveName
			lastID = r.CurveID
			if r.OK {
				okCount++
			} else {
				lastErr = r.Error
			}
		}

		avgMs := float64(total) / float64(*iters)
		fmt.Printf("%-18s pass=%d/%-2d avg_latency=%.1fms group=%s (0x%04X) err=%s\n",
			m.name, okCount, *iters, avgMs, lastCurve, lastID, lastErr)
	}
}
EOF

# 6. Devcontainer config for GitHub Codespaces / VS Code Dev Containers
cat > .devcontainer/devcontainer.json <<'EOF'
{
  "name": "PQC Hybrid TLS 1.3 Lab",
  "image": "mcr.microsoft.com/devcontainers/go:1.24",
  "features": {
    "ghcr.io/devcontainers/features/docker-in-docker:2": {}
  },
  "postCreateCommand": "bash -c 'openssl version && go version'"
}
EOF

# 7. Verification Script
cat > scripts/verify.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

HOST="${1:-127.0.0.1}"
PORT="${2:-8443}"
SNI="${3:-localhost}"

echo "[1/4] Checking OpenSSL ML-KEM KEM availability..."
openssl list -kem-algorithms | grep -iE 'mlkem|ml-kem' || echo "NOTE: OpenSSL < 3.5 detected; use Go 1.24+ client for native X25519MLKEM768."

echo "[2/4] Probing hybrid X25519MLKEM768 handshake..."
openssl s_client -connect "${HOST}:${PORT}" -servername "${SNI}" \
  -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher' || true

echo "[3/4] Probing classical X25519 fallback..."
openssl s_client -connect "${HOST}:${PORT}" -servername "${SNI}" \
  -tls1_3 -groups X25519 </dev/null 2>&1 | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher' || true

echo "[4/4] Checking local interface MTU..."
ip -o link show | awk -F': ' '{print $2, $0}' | grep -oE '^[a-zA-Z0-9._-]+|mtu [0-9]+' | paste - - || true
EOF
chmod +x scripts/verify.sh

echo "Setup complete in $(pwd). Run the demo with:"
echo "  go run ./server -strict=false &"
echo "  sleep 1 && go run ./client -n 10"
