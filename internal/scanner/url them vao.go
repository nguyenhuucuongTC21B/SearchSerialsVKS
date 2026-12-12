
	// Serial / License references
	pageText := strings.ToLower(doc.Text())

	for _, keyword := range []string{
		"serial",
		"license",
		"activation key",
		"product key",
	} {
		if strings.Contains(pageText, keyword) {
			page.Findings = append(
				page.Findings,
				Finding{
					Category: "Serial Analyzer",
					Severity: SeverityInfo,
					Title: "Serial or License reference detected",
					Evidence: keyword,
					Remediation: "Review server-side license validation.",
				},
			)
		}
	}

	// Administrative route references
	adminKeywords := []string{
		"admin",
		"dashboard",
		"manage",
		"control-panel",
	}

	doc.Find("a[href]").Each(
		func(i int, link *goquery.Selection) {
			href, exists := link.Attr("href")
			if !exists {
				return
			}

			for _, keyword := range adminKeywords {
				if strings.Contains(
					strings.ToLower(href), keyword,
				) {
					page.Findings = append(
						page.Findings,
						Finding{
							Category: "Permission",
							Severity: SeverityReview,
							Title: "Administrative route reference detected",
							Evidence: href,
							Remediation: "Verify server-side authorization.",
						},
					)
					break
				}
			}
		},
	)
