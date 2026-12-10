package client

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/pbergman/http-client-utils"
)

func RateLimitResetParser(response *http.Response) (delay time.Duration, reason string, ok bool) {

	if response == nil || response.StatusCode != http.StatusTooManyRequests {
		return 0, "", false
	}

	if value := response.Header.Get("x-rate-limit-reset"); value != "" {
		if timestamp, err := strconv.ParseInt(value, 10, 64); err == nil {
			if delay := time.Until(time.Unix(timestamp, 0)); delay > 0 {
				return delay.Truncate(time.Second) + time.Second, "X-Rate-Limit-Reset", true
			}
		}
	}

	return 0, "", false
}

func AuthRetryVoter(storage Storage, config Config) clientutils.RetryVoter {
	return func(response *http.Response, attempt int) clientutils.Vote {
		if response.StatusCode != http.StatusUnauthorized {
			return clientutils.VoteAbstain
		}

		if attempt >= 2 {
			return clientutils.VoteDeny
		}

		// Clear the rejected token so AuthRequestModifier fetches a fresh one on retry
		_ = storage.Set(config.StorageKey(), nil)

		return clientutils.VoteRetry
	}
}

func AuthRequestModifier(storage Storage, config Config, refresh TokenFetcher) clientutils.RequestModifier {

	return func(request *http.Request) error {

		if false == ContextValue(request.Context(), "authorize", true) {
			return nil
		}

		token, err := storage.Get(config.StorageKey())

		if err != nil {
			return err
		}

		if token == nil || token.IsExpired() {

			value, err := refresh(request.Context(), config)

			if err != nil {
				return err
			}

			token, err = NewToken(value)

			if err != nil {
				return err
			}

			if err := storage.Set(config.StorageKey(), token); err != nil {
				return err
			}
		}

		if token != nil {
			request.Header.Set("authorization", fmt.Sprintf("Bearer %s", token))
		}

		return nil
	}
}
