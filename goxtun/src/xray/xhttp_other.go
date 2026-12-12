//go:build !ios

package xray

import "context"

func setupXHTTP(context.Context, any) func() {
	return nil
}
