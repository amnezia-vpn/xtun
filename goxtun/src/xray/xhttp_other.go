//go:build !darwin

package xray

import "context"

func setupXHTTP(context.Context, any) func() {
	return nil
}
