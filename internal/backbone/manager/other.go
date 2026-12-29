//go:build !linux

package manager

import (
	"context"
	"errors"

	"aravpn/core/schema"
	"aravpn/internal/backbone"
)

func operate(context.Context, string, options, backbone.Pair) (any, string, error) {
	return nil, schema.CodeUnsupported, errors.New("pair activation requires Linux / для запуска нужен Linux")
}
