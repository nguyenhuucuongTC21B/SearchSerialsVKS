
package scanner

import (
	"context"
	"sync"
)

func (s *Scanner) ScanBatch(
	ctx context.Context,
	targets []string,
	workers int,
) []ScanResult {
	if workers < 1 {
		workers = 1
	}

	if workers > 3 {
		workers = 3
	}

	type job struct {
		index int
		url   string
	}

	jobs := make(chan job)
	results := make([]ScanResult, len(targets))

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for item := range jobs {
				if ctx.Err() != nil {
					results[item.index] = ScanResult{
						Target: item.url,
						Status: "CANCELLED",
						Error: ctx.Err().Error(),
					}
					continue
				}

				results[item.index] = s.ScanURL(
					ctx, item.url,
				)
			}
		}()
	}

	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}

		jobs <- job{
			index: i,
			url: target,
		}
	}

	close(jobs)
	wg.Wait()

	return results
}
