package wafdetector

import (
	"net/http"
	"strings"
)

type WAFResult struct {
	Detected bool   `json:"detected"`
	Name     string `json:"name,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
}

type wafSignature struct {
	Header string
	Value  string
	Name   string
	Vendor string
}

var signatures = []wafSignature{
	{"Server", "cloudflare", "Cloudflare", "Cloudflare Inc."},
	{"cf-ray", "", "Cloudflare", "Cloudflare Inc."},
	{"X-Sucuri-ID", "", "Sucuri", "Sucuri Inc."},
	{"X-Sucuri-Cache", "", "Sucuri", "Sucuri Inc."},
	{"X-AWS-WAF", "", "AWS WAF", "Amazon Web Services"},
	{"X-Amz-Cf-Id", "", "CloudFront", "Amazon Web Services"},
	{"X-Azure-Ref", "", "Azure WAF", "Microsoft Azure"},
	{"X-CDN", "Imperva", "Incapsula", "Imperva"},
	{"X-Iinfo", "", "Incapsula", "Imperva"},
	{"X-Powered-By-Plesk", "", "ModSecurity", "Open Source"},
	{"X-Security", "", "ModSecurity", "Open Source"},
	{"X-Firewall", "", "Generic WAF", "Unknown"},
}

func Detect(resp *http.Response) WAFResult {
	// Check headers
	for _, sig := range signatures {
		if sig.Value == "" {
			if resp.Header.Get(sig.Header) != "" {
				return WAFResult{
					Detected: true,
					Name:     sig.Name,
					Vendor:   sig.Vendor,
				}
			}
		} else {
			if strings.Contains(strings.ToLower(resp.Header.Get(sig.Header)), strings.ToLower(sig.Value)) {
				return WAFResult{
					Detected: true,
					Name:     sig.Name,
					Vendor:   sig.Vendor,
				}
			}
		}
	}

	return WAFResult{Detected: false}
}