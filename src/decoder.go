package decoder

import (
	"crypto/aes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
)

// HollowKnightDecoder handles decoding of Hollow Knight save files
type HollowKnightDecoder struct {
	csharpHeader []byte
	aesKey       []byte
}

// NewHollowKnightDecoder creates a new decoder instance
func NewHollowKnightDecoder() *HollowKnightDecoder {
	return &HollowKnightDecoder{
		csharpHeader: []byte{0, 1, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0, 0, 0, 0, 0, 6, 1, 0, 0, 0},
		aesKey:       []byte("UKu52ePUBwetZ9wNX88o54dnfKRu0T1l"),
	}
}

// removePKCS7Padding removes PKCS7 padding from decrypted data
func (h *HollowKnightDecoder) removePKCS7Padding(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty data")
	}
	
	padLength := int(data[len(data)-1])
	if padLength > len(data) || padLength == 0 {
		return nil, fmt.Errorf("invalid padding length: %d", padLength)
	}
	
	return data[:len(data)-padLength], nil
}

// aesDecrypt performs AES ECB decryption and removes PKCS7 padding
func (h *HollowKnightDecoder) aesDecrypt(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(h.aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %v", err)
	}
	
	if len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("data length must be multiple of block size")
	}
	
	decrypted := make([]byte, len(data))
	
	// ECB mode - decrypt each block independently
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Decrypt(decrypted[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	
	// Remove PKCS7 padding
	return h.removePKCS7Padding(decrypted)
}

// parseLengthPrefixedString parses a .NET LengthPrefixedString header
func (h *HollowKnightDecoder) parseLengthPrefixedString(data []byte, offset int) (length int, bytesConsumed int, err error) {
	if offset >= len(data) {
		return 0, 0, fmt.Errorf("offset beyond data length")
	}
	
	length = 0
	shift := 0
	bytesConsumed = 0
	
	for i := 0; i < 5; i++ { // Maximum 5 bytes for length encoding
		if offset+i >= len(data) {
			return 0, 0, fmt.Errorf("incomplete length-prefixed string header")
		}
		
		byteVal := data[offset+i]
		bytesConsumed++
		
		length |= int(byteVal&0x7F) << shift
		shift += 7
		
		if (byteVal & 0x80) == 0 {
			break
		}
	}
	
	return length, bytesConsumed, nil
}

// removeHeader removes the C# binary formatter header
func (h *HollowKnightDecoder) removeHeader(data []byte) ([]byte, error) {
	if len(data) < len(h.csharpHeader)+1 {
		return nil, fmt.Errorf("data too short to contain valid header")
	}
	
	// Check for C# header
	for i, b := range h.csharpHeader {
		if data[i] != b {
			return nil, fmt.Errorf("invalid C# header at position %d", i)
		}
	}
	
	// Remove fixed header and trailing byte (11)
	data = data[len(h.csharpHeader) : len(data)-1]
	
	// Remove length-prefixed string header
	_, bytesConsumed, err := h.parseLengthPrefixedString(data, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to parse length header: %v", err)
	}
	
	return data[bytesConsumed:], nil
}

// DecodePCSave decodes a PC save file (encrypted format)
func (h *HollowKnightDecoder) DecodePCSave(data []byte) (string, error) {
	// Step 1: Remove C# binary formatter header
	data, err := h.removeHeader(data)
	if err != nil {
		return "", fmt.Errorf("failed to remove header: %v", err)
	}
	
	// Step 2: Base64 decode
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		return "", fmt.Errorf("failed to decode base64: %v", err)
	}
	
	// Step 3: AES decrypt
	decrypted, err := h.aesDecrypt(decoded)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt AES: %v", err)
	}
	
	// Step 4: Convert to string
	return string(decrypted), nil
}

// DecodeSwitchSave decodes a Switch save file (plain text format)
func (h *HollowKnightDecoder) DecodeSwitchSave(data []byte) (string, error) {
	return string(data), nil
}

// DecodeSaveFile decodes a Hollow Knight save file and returns the JSON data
func (h *HollowKnightDecoder) DecodeSaveFile(filePath string, isSwitch bool) (map[string]interface{}, error) {
	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return nil, fmt.Errorf("save file not found: %s", filePath)
	}
	
	// Read the file
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %v", err)
	}
	
	var jsonString string
	
	// Decode based on platform
	if isSwitch {
		jsonString, err = h.DecodeSwitchSave(data)
	} else {
		jsonString, err = h.DecodePCSave(data)
	}
	
	if err != nil {
		return nil, err
	}
	
	// Parse JSON
	var saveData map[string]interface{}
	if err := json.Unmarshal([]byte(jsonString), &saveData); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %v", err)
	}
	
	return saveData, nil
}

func main() {
	// Command line flags
	var (
		switchMode = flag.Bool("switch", false, "Treat as Nintendo Switch save file (plain text)")
		outputFile = flag.String("output", "", "Output file path (default: print to stdout)")
		prettyPrint = flag.Bool("pretty", false, "Pretty print JSON output")
		help = flag.Bool("help", false, "Show help message")
	)
	
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <save_file>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Decode Hollow Knight save files from both PC (encrypted) and Switch (plain text) formats.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s user1.dat\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -switch switch_save.dat\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -output decoded.json -pretty user1.dat\n", os.Args[0])
	}
	
	flag.Parse()
	
	if *help {
		flag.Usage()
		os.Exit(0)
	}
	
	// Check if save file is provided
	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "Error: Please provide exactly one save file\n\n")
		flag.Usage()
		os.Exit(1)
	}
	
	saveFile := args[0]
	
	// Create decoder and decode save file
	decoder := NewHollowKnightDecoder()
	saveData, err := decoder.DecodeSaveFile(saveFile, *switchMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	
	// Format output
	var output []byte
	if *prettyPrint {
		output, err = json.MarshalIndent(saveData, "", "  ")
	} else {
		output, err = json.Marshal(saveData)
	}
	
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting JSON: %v\n", err)
		os.Exit(1)
	}
	
	// Write output
	if *outputFile != "" {
		// Ensure output directory exists
		dir := filepath.Dir(*outputFile)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating output directory: %v\n", err)
			os.Exit(1)
		}
		
		if err := ioutil.WriteFile(*outputFile, output, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing to file: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Save data written to: %s\n", *outputFile)
	} else {
		fmt.Println(string(output))
	}
}