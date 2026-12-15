package client

import (
	"context"
)

type ctxKey int

const ctxKeySkipAuth ctxKey = iota

func withSkipAuth(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeySkipAuth, true)
}

func shouldSkipAuth(ctx context.Context) bool {
	skip, _ := ctx.Value(ctxKeySkipAuth).(bool)
	return skip
}
