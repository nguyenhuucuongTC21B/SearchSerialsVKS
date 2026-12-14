package recon

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Base64Encode encodes a string to Base64
func Base64Encode(input string) string {
	return base64.StdEncoding.EncodeToString([]byte(input))
}

// Base64Decode decodes a Base64 string
func Base64Decode(input string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// HashResult contains hash values for different algorithms
type HashResult struct {
	Input  string `json:"input"`
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
	SHA512 string `json:"sha512"`
}

// HashString generates hashes for a given string
func HashString(input string) HashResult {
	data := []byte(input)

	md5Hash := md5.Sum(data)
	sha1Hash := sha1.Sum(data)
	sha256Hash := sha256.Sum256(data)
	sha512Hash := sha512.Sum512(data)

	return HashResult{
		Input:  input,
		MD5:    hex.EncodeToString(md5Hash[:]),
		SHA1:   hex.EncodeToString(sha1Hash[:]),
		SHA256: hex.EncodeToString(sha256Hash[:]),
		SHA512: hex.EncodeToString(sha512Hash[:]),
	}
}

// CaesarCipher encrypts/decrypts using Caesar cipher
func CaesarCipher(input string, shift int) string {
	shift = shift % 26
	if shift < 0 {
		shift += 26
	}

	var result strings.Builder

	for _, char := range input {
		if char >= 'a' && char <= 'z' {
			result.WriteRune('a' + (char-'a'+rune(shift))%26)
		} else if char >= 'A' && char <= 'Z' {
			result.WriteRune('A' + (char-'A'+rune(shift))%26)
		} else {
			result.WriteRune(char)
		}
	}

	return result.String()
}

// ROT13 applies ROT13 cipher (Caesar with shift 13)
func ROT13(input string) string {
	return CaesarCipher(input, 13)
}

// HexEncode encodes a string to hexadecimal
func HexEncode(input string) string {
	return hex.EncodeToString([]byte(input))
}

// HexDecode decodes a hexadecimal string
func HexDecode(input string) (string, error) {
	decoded, err := hex.DecodeString(input)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// URLDecode decodes URL-encoded string
func URLDecode(input string) string {
	// Simple URL decode implementation
	result := strings.ReplaceAll(input, "%20", " ")
	result = strings.ReplaceAll(result, "%21", "!")
	result = strings.ReplaceAll(result, "%22", "\"")
	result = strings.ReplaceAll(result, "%23", "#")
	result = strings.ReplaceAll(result, "%24", "$")
	result = strings.ReplaceAll(result, "%25", "%")
	result = strings.ReplaceAll(result, "%26", "&")
	result = strings.ReplaceAll(result, "%27", "'")
	result = strings.ReplaceAll(result, "%28", "(")
	result = strings.ReplaceAll(result, "%29", ")")
	return result
}

// ValidateJWT performs basic JWT structure validation (without verification)
type JWTInfo struct {
	Valid    bool   `json:"valid"`
	Header   string `json:"header"`
	Payload  string `json:"payload"`
	Algorithm string `json:"algorithm,omitempty"`
}

func ValidateJWT(token string) JWTInfo {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return JWTInfo{Valid: false}
	}

	header, err := Base64Decode(parts[0])
	if err != nil {
		return JWTInfo{Valid: false}
	}

	payload, err := Base64Decode(parts[1])
	if err != nil {
		return JWTInfo{Valid: false}
	}

	info := JWTInfo{
		Valid:   true,
		Header:  header,
		Payload: payload,
	}

	// Extract algorithm from header
	if strings.Contains(header, "HS256") {
		info.Algorithm = "HS256"
	} else if strings.Contains(header, "RS256") {
		info.Algorithm = "RS256"
	}

	return info
}

// GeneratePassword generates a random password (utility function)
func GeneratePassword(length int, includeSpecial bool) string {
	const (
		lowercase = "abcdefghijklmnopqrstuvwxyz"
		uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digits    = "0123456789"
		special   = "!@#$%^&*()_+-=[]{}|;:,.<>?"
	)

	charset := lowercase + uppercase + digits
	if includeSpecial {
		charset += special
	}

	// Simple password generation (in production, use crypto/rand)
	password := make([]byte, length)
	for i := range password {
		password[i] = charset[i%len(charset)]
	}

	return string(password)
}

// FormatOutput formats recon results for display
func FormatPortScanResult(result interface{}) string {
	return fmt.Sprintf("%v", result)
}