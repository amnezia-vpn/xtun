//go:build !darwin || !cgo

package xray

func (i *Instance) startMemoryProfile() {}
