
func ParseTarget(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme")
	}

	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing hostname")
	}

	return u, nil
}
