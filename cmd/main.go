package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/mr-tron/base58/base58"
)

//go:embed index.html
var indexHTML []byte

// Request payload structure
type SigRequest struct {
	Message    string `json:"message"`
	PayloadHex string `json:"payload_hex"`
	Address    string `json:"address"`
	Key        string `json:"key"`
	Signature  string `json:"signature"`
}

func openBrowser(url string) {
	var cmd string
	var args []string

	switch runtime.GOOS {
	case "windows":
		cmd = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", url}
	case "darwin":
		cmd = "open"
		args = []string{url}
	default: // Linux, etc.
		cmd = "xdg-open"
		args = []string{url}
	}

	if err := exec.Command(cmd, args...).Start(); err != nil {
		log.Printf("Failed to open browser: %v\n", err)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("./binary hexdata")
		os.Exit(1)
	}

	dataPassed, err := hex.DecodeString(os.Args[1])
	if err != nil {
		fmt.Println("invalid hex", os.Args[1])
		os.Exit(1)
	}

	server := &http.Server{
		Addr: ":8872",
	}

	http.HandleFunc("/sig", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Invalid method", http.StatusMethodNotAllowed)
			return
		}

		var req SigRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
			return
		}

		valid, _, did, pubKey, edSig, _ := VerifyEternlSignature(req.Signature, req.Key)
		if !valid {
			goto killProcess
		}

		fmt.Printf("DID:[%s]\n", did)
		fmt.Printf("Address:[%s]\n", req.Address)
		fmt.Printf("PubKey:[%s]\n", pubKey)
		fmt.Printf("PubKeyRaw:[%s]\n", req.Key)
		fmt.Printf("Signature:[%s]\n", req.Signature)
		fmt.Printf("EDSignature:[%s]\n", edSig)

		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","message":"signature received"}`)

	killProcess:
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			defer cancel()

			if err := server.Shutdown(ctx); err != nil {
				log.Printf("Server shutdown failed: %v\n", err)
			} else {
				log.Println("Server stopped.")
			}
		}()
	})

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(indexHTML)
	})

	go func() {
		time.Sleep(800 * time.Millisecond)
		openBrowser("http://localhost:8872?msg=" + string(dataPassed))
	}()

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}

// VerifyEternlSignature verifies a signature from Eternl's signData output
// signatureHex = JSON "signature" field
// keyHex = JSON "key" field
// Returns: valid, payload (bytes), DID, error
func VerifyEternlSignature(signatureHex, keyHex string) (bool, []byte, string, string, string, error) {

	// Decode signature hex
	sigBytes, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false, nil, "", "", "", fmt.Errorf("invalid signature hex: %w", err)
	}

	// Decode COSE_Sign1 (streaming decoder ignores trailing bytes)
	dec := cbor.NewDecoder(bytes.NewReader(sigBytes))
	var coseSign1 []interface{}
	if err := dec.Decode(&coseSign1); err != nil {
		return false, nil, "", "", "", fmt.Errorf("failed to decode COSE_Sign1: %w", err)
	}

	if len(coseSign1) != 4 {
		return false, nil, "", "", "", fmt.Errorf("unexpected COSE_Sign1 length: %d", len(coseSign1))
	}

	protected, ok := coseSign1[0].([]byte)
	if !ok {
		return false, nil, "", "", "", fmt.Errorf("invalid protected headers")
	}
	payload, ok := coseSign1[2].([]byte)
	if !ok {
		return false, nil, "", "", "", fmt.Errorf("invalid payload")
	}
	signature, ok := coseSign1[3].([]byte)
	if !ok {
		return false, nil, "", "", "", fmt.Errorf("invalid signature bytes")
	}

	//  Decode COSE key
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return false, nil, "", "", "", fmt.Errorf("invalid key hex: %w", err)
	}

	var coseKey map[interface{}]interface{}
	if err := cbor.Unmarshal(keyBytes, &coseKey); err != nil {
		return false, nil, "", "", "", fmt.Errorf("failed to decode COSE key: %w", err)
	}

	pubKeyBytes, ok := coseKey[int64(-2)].([]byte)
	if !ok {
		return false, nil, "", "", "", fmt.Errorf("COSE key missing x-coordinate")
	}

	// build SigStructure (CIP-8)
	sigStruct := []interface{}{
		"Signature1",
		protected,
		[]byte{}, // external AAD empty
		payload,
	}

	fmt.Println("len protected ", len(protected), hex.EncodeToString(protected))

	sigStructBytes, err := cbor.Marshal(sigStruct)
	if err != nil {
		return false, nil, "", "", "", fmt.Errorf("failed to marshal SigStructure: %w", err)
	}

	//  Verify signature
	valid := ed25519.Verify(pubKeyBytes, sigStructBytes, signature)

	// Convert public key to DID
	prefix := []byte{0xED, 0x01} // multicodec for Ed25519
	didKey := "did:key:" + base58.Encode(append(prefix, pubKeyBytes...))

	// Convert to libp2p public key
	libp2pPubKey, err := crypto.UnmarshalEd25519PublicKey(pubKeyBytes)
	if err != nil {
		fmt.Printf("Failed to unmarshal libp2p public key: %v\n", err)
	} else {
		// Generate Peer ID
		peerID, err := peer.IDFromPublicKey(libp2pPubKey)
		if err != nil {
			fmt.Printf("Failed to generate Peer ID: %v\n", err)
		} else {
			fmt.Printf("Libp2p PeerID:[%s]\n", peerID.String())
		}
	}

	libp2pPubKeyBytes, err := crypto.MarshalPublicKey(libp2pPubKey)
	if err != nil {
		fmt.Printf("Failed to marshal libp2p public key: %v\n", err)
	}

	pubkeyStr := hex.EncodeToString(libp2pPubKeyBytes)

	edsig := hex.EncodeToString(signature)

	return valid, payload, didKey, pubkeyStr, edsig, nil
}

func Ed25519PubKeyToDID(pubKey []byte) (string, error) {
	// multicodec prefix for Ed25519 (0xED01)
	prefix := []byte{0xED, 0x01}

	// prepend prefix to public key
	data := append(prefix, pubKey...)

	// Base58BTC encode
	encoded := base58.Encode(data)

	//  prepend did:key:
	did := "did:key:" + encoded
	return did, nil
}
